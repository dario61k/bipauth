/*
@author: Dario61K
@description:

@features:
	- SignUp
	- Login
	- Get User Info
*/

package main

import (
	"bipauth_client/words"
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

var (
	WORD_MAP  map[string]uint16
	WORD_LIST []string

	PRIVATE_KEY string
	PUBLIC_KEY  string
	DIRECTION   string

	ACCESS_TOKEN string

	reader    = bufio.NewReader(os.Stdin)
	ch_loader = make(chan struct{}, 1)
)

func main() {
	loadWordList()

	for {
		fmt.Print("\033[H\033[2J")
		fmt.Println("====================================")
		fmt.Println("  Welcome to the BIP32Auth Client!")
		fmt.Println("====================================")

		fmt.Println("\nPlease select an option:")
		fmt.Println("1. Sign Up")
		fmt.Println("2. Login")
		fmt.Println("3. Get current user info")
		fmt.Println("4. Exit")

		choice := readInt()

		switch choice {
		case 1:
			signUp()
		case 2:
			login()
		case 3:
			getUserInfo()
		case 4:
			fmt.Println("Exiting...")
			return
		default:
			fmt.Println("Invalid option, please try again.")
		}
	}

}

func loadWordList() {
	wordMap, wordList, err := words.GetWordList()
	if err != nil {
		log.Fatal(fmt.Printf("Error loading word list: %v\n", err))
	}
	WORD_MAP = wordMap
	WORD_LIST = wordList
}

func readLine() string {
	line, _ := reader.ReadString('\n')
	return strings.TrimSpace(line)
}

func readInt() int {
	line := readLine()
	n, _ := strconv.Atoi(line)
	return n
}

func loader(message string) {
	for len(ch_loader) > 0 {
		fmt.Printf("\r%s", message)
		for range 4 {
			time.Sleep(500 * time.Millisecond)
			fmt.Print(".")
		}
		fmt.Print("\r\033[2K")
	}
}

func signUp() {

	fmt.Print("\033[H\033[2J")

	fmt.Println("=====================================")
	fmt.Println("              Sign Up")
	fmt.Println("=====================================")

	var username, password, confirmPassword string

	fmt.Print("Enter username: ")

	username = readLine()

	for {
		fmt.Print("Enter password: ")
		password = readLine()
		fmt.Print("Confirm password: ")
		confirmPassword = readLine()
		/* 		if len(password) < 8 {
			fmt.Println("Password must be at least 8 characters. Try again? (y/n)")
			retry := readLine()
			if retry != "y" && retry != "Y" {
				return
			} else {
				continue
			}
		} */
		if password != confirmPassword {
			fmt.Println("Passwords do not match. Try again? (y/n)")
			retry := readLine()
			if retry != "y" && retry != "Y" {
				return
			}
		} else {
			break
		}

	}

	ch_loader <- struct{}{}

	go loader(fmt.Sprintf("Signing up user %s", username))

	entropyBytes := make([]byte, 16)
	rand.Read(entropyBytes)
	entropyBits := make([]byte, 0, 128)
	for _, b := range entropyBytes {
		for i := 7; i >= 0; i-- {
			bit := (b >> i) & 1
			entropyBits = append(entropyBits, bit)
		}
	}

	hash := sha256.Sum256(entropyBits)

	checksumBits := make([]byte, 4)
	for i := range 4 {
		checksumBits[i] = (hash[0] >> (7 - i)) & 1
	}

	entro_check := append(entropyBits, checksumBits...)

	//var mnemonic []byte

for i := 0; i < len(entro_check); i += 11 {
	end := min(i + 11, len(entro_check))
	block := entro_check[i:end]
	fmt.Println(block)
}

	<-ch_loader
	fmt.Print("\r\033[2K")

	fmt.Println(entro_check)

	fmt.Printf("\nUser %s signed up successfully!\n", username)
	fmt.Println("Press Enter to continue...")
	fmt.Scanln()

}

func login() {
	fmt.Print("\033[H\033[2J")
	fmt.Println("=====================================")
	fmt.Println("              Login")
	fmt.Println("=====================================")

	var mnemonic, password string
	for {
		fmt.Print("Enter mnemonic: ")
		mnemonic = readLine()
		words := strings.Split(mnemonic, " ")
		if len(words) != 12 {
			fmt.Println("Mnemonic must be 12 words. Try again? (y/n)")
			retry := readLine()
			if retry != "y" && retry != "Y" {
				return
			}
		} else {
			break
		}
	}

	fmt.Println(password)

	fmt.Print("Enter password: ")
	password = readLine()

	ch_loader <- struct{}{}

	go loader("Logging in user")

	time.Sleep(3 * time.Second)

	<-ch_loader
	fmt.Print("\r\033[2K")

	fmt.Printf("\nUser logged in successfully!\n")
	fmt.Println("Press Enter to continue...")
	fmt.Scanln()

}

func getUserInfo() {
	fmt.Print("\033[H\033[2J")

	if ACCESS_TOKEN == "" {
		fmt.Println("You must be logged in to view user information.")
		fmt.Println("Press Enter to continue...")
		fmt.Scanln()
		return
	}

	fmt.Println("=====================================")
	fmt.Println("           User Information")
	fmt.Println("=====================================")
}
