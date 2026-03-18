package helpers

import (
	"crypto/rand"
	"log"
)

func GenerateBits() []byte {

	b := make([]byte, 16)
	_, err := rand.Read(b)
	if err != nil {
		log.Fatal("Error generating random bits: ", err)
	}

	return b
	
}