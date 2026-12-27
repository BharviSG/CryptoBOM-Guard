// Static analysis fixture: do not run.
package inventory

import (
    legacy "crypto/md5"
    "crypto/sha512"
)

func inventory() {
    _ = legacy.New()
    _ = sha512.New()
}