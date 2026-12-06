package main

import (
	"encoding/json"
	"log"
	"os"

	"github.com/Ati054/xroute-openwrt/internal/rulesets"
)

func main() {
	choices, err := rulesets.Featured()
	if err != nil {
		log.Fatal(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(choices); err != nil {
		log.Fatal(err)
	}
}
