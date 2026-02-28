# micropython.mk - Build _ec_p256 user C module (Make-based ports).

EC_P256_MOD_DIR := $(USERMOD_DIR)

SRC_USERMOD += $(EC_P256_MOD_DIR)/mod_ec_p256.c
CFLAGS_USERMOD += -I$(EC_P256_MOD_DIR)
