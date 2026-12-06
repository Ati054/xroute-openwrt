package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/Ati054/xroute-openwrt/internal/rulesets"
)

func main() {
	args := os.Args[1:]
	networks := len(args) == 4 && args[0] == "--service-networks"
	if networks {
		args = args[1:]
	}
	if len(args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: sign-release KEY_PEM MANIFEST SIGNATURE | sign-release --service-networks KEY_PEM CATALOG SIGNED_CATALOG")
		os.Exit(2)
	}
	key, err := os.ReadFile(args[0])
	if err != nil {
		die(err)
	}
	block, _ := pem.Decode(key)
	if block == nil {
		die(fmt.Errorf("invalid signing key"))
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		die(err)
	}
	private, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		die(fmt.Errorf("Ed25519 key required"))
	}
	data, err := os.ReadFile(args[1])
	if err != nil {
		die(err)
	}
	if len(data) == 0 || len(data) > 16384 {
		die(fmt.Errorf("invalid manifest size"))
	}
	signature := ed25519.Sign(private, data)
	output := []byte(base64.StdEncoding.EncodeToString(signature) + "\n")
	if networks {
		doc := rulesets.ServiceNetworkDocument{Payload: data, Signature: signature}
		if _, err := doc.Catalog(); err != nil {
			die(err)
		}
		output, err = json.Marshal(doc)
		if err != nil {
			die(err)
		}
		output = append(output, '\n')
	}
	if err = os.WriteFile(args[2], output, 0644); err != nil {
		die(err)
	}
}
func die(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
