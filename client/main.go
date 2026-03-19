package main

import (
	"bipauth_client/words"
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"golang.org/x/crypto/pbkdf2"
)

var (
	WORD_MAP  map[string]uint16
	WORD_LIST []string

	PRIVATE_KEY  string
	PUBLIC_KEY   string
	DIRECTION    string
	ACCESS_TOKEN string

	reader    = bufio.NewReader(os.Stdin)
	ch_loader = make(chan struct{}, 1)
)

const SERVER = "http://localhost:8080"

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

func BitsToInt(bits []byte) int {
	var result int
	for _, b := range bits {
		result <<= 1
		result |= int(b)
	}
	return result
}

func bitsStringToBytes(s string) ([]byte, error) {
	if len(s)%8 != 0 {
		return nil, fmt.Errorf("bits length must be multiple of 8")
	}
	result := make([]byte, len(s)/8)
	for i := 0; i < len(result); i++ {
		var b byte
		for j := 0; j < 8; j++ {
			b <<= 1
			if s[i*8+j] == '1' {
				b |= 1
			}
		}
		result[i] = b
	}
	return result, nil
}

func deriveKeysFromMnemonic(mnemonic string) (privKey *btcec.PrivateKey, pubKeyHex, address string) {
	seed := pbkdf2.Key([]byte(mnemonic), []byte("mnemonic"), 2048, 64, sha512.New)

	mac := hmac.New(sha512.New, []byte("Bitcoin seed"))
	mac.Write(seed)
	result := mac.Sum(nil)

	privKey, _ = btcec.PrivKeyFromBytes(result[:32])
	addr, _ := btcutil.NewAddressPubKeyHash(
		btcutil.Hash160(privKey.PubKey().SerializeCompressed()),
		&chaincfg.MainNetParams,
	)

	pubKeyHex = hex.EncodeToString(privKey.PubKey().SerializeCompressed())
	address = addr.EncodeAddress()
	return
}

func signUp() {
	fmt.Print("\033[H\033[2J")
	fmt.Println("=====================================")
	fmt.Println("              Sign Up")
	fmt.Println("=====================================")

	fmt.Print("Enter username: ")
	username := readLine()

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

	hash := sha256.Sum256(entropyBytes)
	checksumBits := make([]byte, 4)
	for i := range 4 {
		checksumBits[i] = (hash[0] >> (7 - i)) & 1
	}

	entro_check := append(entropyBits, checksumBits...)
	var mnemonic []string
	for i := 0; i < len(entro_check); i += 11 {
		block := entro_check[i : i+11]
		mnemonic = append(mnemonic, WORD_LIST[BitsToInt(block)])
	}

	mnemonicStr := strings.Join(mnemonic, " ")
	_, _, address := deriveKeysFromMnemonic(mnemonicStr)

	body, _ := json.Marshal(map[string]string{
		"username": username,
		"address":  address,
	})
	resp, err := http.Post(SERVER+"/signup", "application/json", bytes.NewReader(body))

	<-ch_loader
	fmt.Print("\r\033[2K")

	if err != nil {
		fmt.Println("\nError connecting to server:", err)
		fmt.Println("Press Enter to continue...")
		fmt.Scanln()
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		var errResp map[string]string
		json.NewDecoder(resp.Body).Decode(&errResp)
		fmt.Println("\nServer error:", errResp["error"])
		fmt.Println("Press Enter to continue...")
		fmt.Scanln()
		return
	}

	fmt.Printf("\nUser %s signed up successfully!\n", username)
	fmt.Println("\nThese are the words you need to access your account. Make sure to save them before continuing. Losing them is equivalent to losing access to your account.")
	fmt.Println("\n==========================================================================================================================")
	fmt.Println(mnemonicStr)
	fmt.Println("==========================================================================================================================")
	fmt.Println("\nPress Enter to continue...")
	fmt.Scanln()
}

func login() {
	fmt.Print("\033[H\033[2J")
	fmt.Println("=====================================")
	fmt.Println("              Login")
	fmt.Println("=====================================")

	var mnemonic string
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

	ch_loader <- struct{}{}
	go loader("Logging in user")

	mnemonicA := strings.Split(mnemonic, " ")
	wordIndex := make([]uint16, 0, 12)
	for _, m := range mnemonicA {
		wordIndex = append(wordIndex, WORD_MAP[m])
	}

	var bits string
	for _, wi := range wordIndex {
		bits += fmt.Sprintf("%011b", wi)
	}

	entropyBits := bits[:128]
	checksumBits := bits[128:]

	entropyBytes, err := bitsStringToBytes(entropyBits)
	if err != nil {
		<-ch_loader
		fmt.Print("\r\033[2K")
		fmt.Println("invalida mnemonic")
		fmt.Println("Press Enter to continue...")
		fmt.Scanln()
		return
	}

	hash := sha256.Sum256(entropyBytes)

	expectedChecksum := fmt.Sprintf("%04b", hash[0]>>4)

	if checksumBits != expectedChecksum {
		<-ch_loader
		fmt.Print("\r\033[2K")
		fmt.Println("invalida mnemonic")
		fmt.Println("Press Enter to continue...")
		fmt.Scanln()
		return
	}

	privKey, pubKeyHex, address := deriveKeysFromMnemonic(mnemonic)

	PRIVATE_KEY = hex.EncodeToString(privKey.Serialize())
	PUBLIC_KEY = pubKeyHex
	DIRECTION = address

	body, _ := json.Marshal(map[string]string{"address": DIRECTION})
	resp, err := http.Post(SERVER+"/login", "application/json", bytes.NewReader(body))
	if err != nil {
		<-ch_loader
		fmt.Print("\r\033[2K")
		fmt.Println("\nError connecting to server:", err)
		fmt.Println("Press Enter to continue...")
		fmt.Scanln()
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		<-ch_loader
		fmt.Print("\r\033[2K")
		var errResp map[string]string
		json.NewDecoder(resp.Body).Decode(&errResp)
		fmt.Println("\nServer error:", errResp["error"])
		fmt.Println("Press Enter to continue...")
		fmt.Scanln()
		return
	}

	var challengeResp map[string]string
	json.NewDecoder(resp.Body).Decode(&challengeResp)
	challenge := challengeResp["challenge"]

	challengeHash := sha256.Sum256([]byte(challenge))
	sig := ecdsa.Sign(privKey, challengeHash[:])

	body2, _ := json.Marshal(map[string]string{
		"address":    DIRECTION,
		"public_key": PUBLIC_KEY,
		"signature":  hex.EncodeToString(sig.Serialize()),
	})
	resp2, err := http.Post(SERVER+"/login2", "application/json", bytes.NewReader(body2))
	if err != nil {
		<-ch_loader
		fmt.Print("\r\033[2K")
		fmt.Println("\nError connecting to server:", err)
		fmt.Println("Press Enter to continue...")
		fmt.Scanln()
		return
	}
	defer resp2.Body.Close()

	<-ch_loader

	fmt.Print("\r\033[2K")

	if resp2.StatusCode != http.StatusOK {
		var errResp map[string]string
		json.NewDecoder(resp2.Body).Decode(&errResp)
		fmt.Println("\nLogin failed:", errResp["error"])
		fmt.Println("Press Enter to continue...")
		fmt.Scanln()
		return
	}

	var tokenResp map[string]string
	json.NewDecoder(resp2.Body).Decode(&tokenResp)
	ACCESS_TOKEN = tokenResp["token"]

	fmt.Printf("\nUser logged in successfully!\n")
	fmt.Printf("Address: %s\n", DIRECTION)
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

	req, _ := http.NewRequest(http.MethodGet, SERVER+"/me", nil)
	req.Header.Set("Authorization", "Bearer "+ACCESS_TOKEN)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Println("Error connecting to server:", err)
		fmt.Println("Press Enter to continue...")
		fmt.Scanln()
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		var errResp map[string]string
		json.NewDecoder(resp.Body).Decode(&errResp)
		fmt.Println("Error:", errResp["error"])
		fmt.Println("Press Enter to continue...")
		fmt.Scanln()
		return
	}

	var info map[string]string
	json.NewDecoder(resp.Body).Decode(&info)

	fmt.Println("=====================================")
	fmt.Println("           User Information")
	fmt.Println("=====================================")
	fmt.Printf("Username: %s\n", info["username"])
	fmt.Printf("Address:  %s\n", info["address"])
	fmt.Println("\nPress Enter to continue...")
	fmt.Scanln()
}
