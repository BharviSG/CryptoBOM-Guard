// Static analysis fixture: do not compile or run.
#include <openssl/evp.h>

void inventory() {
    EVP_des_cbc();
    EVP_sha256();
}