package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
)

func main() {
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	h := sha1.New()
	cfg := &tls.Config{MinVersion: tls.VersionTLS10}
	_, _, _, _ = key, priv, h, cfg
}
