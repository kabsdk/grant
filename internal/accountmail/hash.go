package accountmail

import (
	"crypto/sha256"
	p "grant/internal/accountprotocol"
)

func hash(token p.Secret) []byte { h := sha256.Sum256([]byte(token)); return h[:] }
