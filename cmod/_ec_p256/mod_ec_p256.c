/*
 * mod_ec_p256.c - MicroPython C module for NIST P-256 ECDSA via mbedtls.
 *
 * Exposes three functions to Python:
 *   _ec_p256.compute_public_key(privkey_32B) -> bytes(64)   # x(32) || y(32)
 *   _ec_p256.sign(privkey_32B, hash_32B)     -> bytes(64)   # r(32) || s(32)
 *   _ec_p256.ecdh(privkey_32B, peer_64B)     -> bytes(32)   # shared x
 *
 * The sign() output is low-S normalised (BIP-62 / FIDO canonical form).
 * Nonce generation is handled internally by mbedtls ctr_drbg (no caller-
 * supplied k), which is both simpler and more secure than external nonces.
 */

/* Allow direct access to mbedtls struct members (needed for ecp point
   coordinates and group order).  Same approach as extmod/mbedtls_alt.c. */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "py/runtime.h"
#include "py/obj.h"

#include <string.h>

#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"

/* helpers */

/* Validate a bytes-like argument and return its buffer + length. */
static void get_bytes(mp_obj_t obj, const uint8_t **buf, size_t expected,
                      const char *name) {
    mp_buffer_info_t info;
    mp_get_buffer_raise(obj, &info, MP_BUFFER_READ);
    if (info.len != expected) {
        mp_raise_msg_varg(&mp_type_ValueError,
            MP_ERROR_TEXT("%s must be %d bytes"), name, (int)expected);
    }
    *buf = info.buf;
}

/* Seed a fresh ctr_drbg from hardware entropy.  Returns 0 on success. */
static int drbg_init(mbedtls_entropy_context *ent,
                     mbedtls_ctr_drbg_context *drbg) {
    mbedtls_entropy_init(ent);
    mbedtls_ctr_drbg_init(drbg);
    const unsigned char pers[] = "mp_ec_p256";
    return mbedtls_ctr_drbg_seed(drbg, mbedtls_entropy_func, ent,
                                 pers, sizeof(pers) - 1);
}

static void drbg_free(mbedtls_entropy_context *ent,
                      mbedtls_ctr_drbg_context *drbg) {
    mbedtls_ctr_drbg_free(drbg);
    mbedtls_entropy_free(ent);
}

/* Raise a ValueError with the mbedtls error code. */
static void raise_mbed_error(int ret, const char *op) {
    (void)ret;
    mp_raise_msg_varg(&mp_type_ValueError,
        MP_ERROR_TEXT("%s failed: -0x%04X"), op, (unsigned)(-ret));
}

/* compute_public_key */

static mp_obj_t mod_compute_public_key(mp_obj_t privkey_obj) {
    const uint8_t *priv;
    get_bytes(privkey_obj, &priv, 32, "privkey");

    int ret;
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);

    ret = drbg_init(&ent, &drbg);
    if (ret != 0) { raise_mbed_error(ret, "drbg_seed"); }

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (ret != 0) { goto fail; }

    ret = mbedtls_mpi_read_binary(&d, priv, 32);
    if (ret != 0) { goto fail; }

    /* Q = d * G - drbg is used for blinding countermeasures. */
    ret = mbedtls_ecp_mul(&grp, &Q, &d, &grp.G,
                          mbedtls_ctr_drbg_random, &drbg);
    if (ret != 0) { goto fail; }

    /* Serialise Q as uncompressed: 04 || x(32) || y(32).
       We output only the x||y portion (skip the 0x04 tag byte). */
    uint8_t tmp[65];
    size_t olen = 0;
    ret = mbedtls_ecp_point_write_binary(
        &grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, tmp, sizeof(tmp));
    if (ret != 0) { goto fail; }

    uint8_t out[64];
    memcpy(out, tmp + 1, 64);  /* skip 0x04 tag */

    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    drbg_free(&ent, &drbg);

    return mp_obj_new_bytes(out, 64);

fail:
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    drbg_free(&ent, &drbg);
    raise_mbed_error(ret, "compute_public_key");
    return mp_const_none;  /* unreachable */
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_compute_public_key_obj,
                                 mod_compute_public_key);

/* sign */

static mp_obj_t mod_sign(mp_obj_t privkey_obj, mp_obj_t hash_obj) {
    const uint8_t *priv, *hash;
    get_bytes(privkey_obj, &priv, 32, "privkey");
    get_bytes(hash_obj,    &hash, 32, "hash");

    int ret;
    mbedtls_ecp_group grp;
    mbedtls_mpi d, r, s;
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    ret = drbg_init(&ent, &drbg);
    if (ret != 0) { raise_mbed_error(ret, "drbg_seed"); }

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (ret != 0) { goto fail; }

    ret = mbedtls_mpi_read_binary(&d, priv, 32);
    if (ret != 0) { goto fail; }

    ret = mbedtls_ecdsa_sign(&grp, &r, &s, &d, hash, 32,
                             mbedtls_ctr_drbg_random, &drbg);
    if (ret != 0) { goto fail; }

    /* Low-S normalisation:  if s > N/2 then s = N - s. */
    {
        mbedtls_mpi half_n;
        mbedtls_mpi_init(&half_n);
        mbedtls_mpi_copy(&half_n, &grp.N);
        mbedtls_mpi_shift_r(&half_n, 1);          /* half_n = N >> 1 */
        if (mbedtls_mpi_cmp_mpi(&s, &half_n) > 0) {
            mbedtls_mpi_sub_mpi(&s, &grp.N, &s);  /* s = N - s      */
        }
        mbedtls_mpi_free(&half_n);
    }

    /* Write r(32) || s(32). */
    uint8_t out[64];
    ret = mbedtls_mpi_write_binary(&r, out,      32);
    if (ret != 0) { goto fail; }
    ret = mbedtls_mpi_write_binary(&s, out + 32, 32);
    if (ret != 0) { goto fail; }

    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    drbg_free(&ent, &drbg);

    return mp_obj_new_bytes(out, 64);

fail:
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    drbg_free(&ent, &drbg);
    raise_mbed_error(ret, "ecdsa_sign");
    return mp_const_none;  /* unreachable */
}
static MP_DEFINE_CONST_FUN_OBJ_2(mod_sign_obj, mod_sign);

/* ecdh */

/*
 * _ec_p256.ecdh(privkey_32B, peer_pub_64B) -> bytes(32)
 *
 * Compute the x-coordinate of  privkey * peer_pub  on P-256.
 * The peer public key is validated (must be on the curve and not the
 * point at infinity) before the scalar multiplication is performed.
 * Returns 32 bytes: the big-endian x-coordinate of the shared point.
 */
static mp_obj_t mod_ecdh(mp_obj_t privkey_obj, mp_obj_t peer_pub_obj) {
    const uint8_t *priv, *peer;
    get_bytes(privkey_obj,  &priv, 32, "privkey");
    get_bytes(peer_pub_obj, &peer, 64, "peer_pub");

    int ret;
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point P, R;
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&P);
    mbedtls_ecp_point_init(&R);

    ret = drbg_init(&ent, &drbg);
    if (ret != 0) { raise_mbed_error(ret, "drbg_seed"); }

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (ret != 0) { goto fail; }

    /* Import peer public key: prepend the 0x04 tag for uncompressed. */
    uint8_t peer_unc[65];
    peer_unc[0] = 0x04;
    memcpy(peer_unc + 1, peer, 64);
    ret = mbedtls_ecp_point_read_binary(&grp, &P, peer_unc, 65);
    if (ret != 0) { goto fail; }

    /* Validate peer key is on the curve and not at infinity. */
    ret = mbedtls_ecp_check_pubkey(&grp, &P);
    if (ret != 0) { goto fail; }

    /* Import private scalar. */
    ret = mbedtls_mpi_read_binary(&d, priv, 32);
    if (ret != 0) { goto fail; }

    /* R = d * P - drbg provides blinding countermeasures. */
    ret = mbedtls_ecp_mul(&grp, &R, &d, &P,
                          mbedtls_ctr_drbg_random, &drbg);
    if (ret != 0) { goto fail; }

    /* Extract x-coordinate as 32 big-endian bytes. */
    uint8_t out[32];
    ret = mbedtls_mpi_write_binary(&R.X, out, 32);
    if (ret != 0) { goto fail; }

    mbedtls_ecp_point_free(&R);
    mbedtls_ecp_point_free(&P);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    drbg_free(&ent, &drbg);

    return mp_obj_new_bytes(out, 32);

fail:
    mbedtls_ecp_point_free(&R);
    mbedtls_ecp_point_free(&P);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    drbg_free(&ent, &drbg);
    raise_mbed_error(ret, "ecdh");
    return mp_const_none;  /* unreachable */
}
static MP_DEFINE_CONST_FUN_OBJ_2(mod_ecdh_obj, mod_ecdh);

/* module definition */

static const mp_rom_map_elem_t mp_module_ec_p256_globals_table[] = {
    { MP_ROM_QSTR(MP_QSTR___name__),           MP_ROM_QSTR(MP_QSTR__ec_p256) },
    { MP_ROM_QSTR(MP_QSTR_compute_public_key),  MP_ROM_PTR(&mod_compute_public_key_obj) },
    { MP_ROM_QSTR(MP_QSTR_sign),                MP_ROM_PTR(&mod_sign_obj) },
    { MP_ROM_QSTR(MP_QSTR_ecdh),                MP_ROM_PTR(&mod_ecdh_obj) },
};
static MP_DEFINE_CONST_DICT(mp_module_ec_p256_globals,
                            mp_module_ec_p256_globals_table);

const mp_obj_module_t mp_module_ec_p256 = {
    .base    = { &mp_type_module },
    .globals = (mp_obj_dict_t *)&mp_module_ec_p256_globals,
};

MP_REGISTER_MODULE(MP_QSTR__ec_p256, mp_module_ec_p256);
