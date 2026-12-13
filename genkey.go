package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

func main() {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	fmt.Printf("NGINX_GUARD_SIGNING_KEY=%s\n", base64.StdEncoding.EncodeToString(privateKey))
	fmt.Printf("NGINX_GUARD_PUBLIC_KEY=%s\n", base64.StdEncoding.EncodeToString(publicKey))
}
