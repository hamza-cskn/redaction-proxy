package testkit

import (
	"fmt"
	"strings"
)

// Kind is a secret of one kind, and a key that makes a project's file say so.
type Kind struct{ Name, Key, Value string }

// Kinds returns a secret of every kind that the proxy treats in a way of its
// own. For another seed, below 5000, they are others, and none is a part of
// one of these.
func Kinds(seed int) []Kind {
	s := uint64(seed)
	a, b := seed/100, seed%100
	card := fmt.Sprintf("411111%09d", seed)
	return []Kind{
		{"address", "host", fmt.Sprintf("10.%d.%d.44", 100+a, 100+b)},
		{"public address", "host", fmt.Sprintf("34.%d.%d.67", 100+a, 100+b)},
		{"IPv6 address", "host", fmt.Sprintf("2a01:4f8:%x::5", 0x1000+seed)},
		{"network", "cidr", fmt.Sprintf("10.%d.%d.0/24", 200+a, 100+b)},
		{"host", "host", fmt.Sprintf("db%d.corp.internal", 1000+seed)},
		{"e-mail address", "email", fmt.Sprintf("jane.doe%d@acme-mail.com", 1000+seed)},
		{"password", "password", Entropy(8, 20000+s) + "4" + Entropy(7, 25000+s)},
		{"password with dots", "password", fmt.Sprintf("Tiger.moon.%dx", 1000+seed)},
		{"password like a version", "password", fmt.Sprintf("%02d.12.%d", 1+seed/200, 1900+seed%200)},
		{"password that is a word", "password", Word(s)},
		{"password that is a number", "password", fmt.Sprintf("4%04d", seed)},
		{"short password", "password", fmt.Sprintf("x%d%c%c", seed%10, 'A'+seed/10%26, 'a'+seed/260)},
		{"token", "api_token", Entropy(32, 30000+s)},
		{"token with dots", "api_token", "SG." + Entropy(22, 40000+s) + "." + Entropy(43, 50000+s)},
		{"token of hex digits", "api_token", hexDigits(s)},
		{"key for browsers", "api_key", "pk_test_" + Entropy(40, 90000+s)},
		{"JWT", "token", JWT(`{"alg":"HS256","typ":"JWT"}`, fmt.Sprintf(`{"sub":"%d","iat":1516239022}`, seed), Entropy(43, 60000+s))},
		{"private key", "key", PrivateKey("RSA", Entropy(64, 70000+s)+"\n"+Entropy(64, 80000+s))},
		{"card number", "card", card + luhn(card)},
	}
}

// Word returns a word of its own for each seed: letters that can be read.
func Word(seed uint64) string {
	const consonants, vowels = "bdfgklmnprstvz", "aeiou"
	var b strings.Builder
	b.WriteString("wo")
	for range 4 {
		b.WriteByte(consonants[seed%14])
		seed /= 14
		b.WriteByte(vowels[seed%5])
		seed /= 5
	}
	return b.String()
}

// hexDigits returns twelve of the hex digits, each once.
func hexDigits(seed uint64) string {
	all := []byte("0a1b2c3d4e5f6789")
	for i := range all {
		j := i + int(seed%uint64(len(all)-i))
		all[i], all[j] = all[j], all[i]
		seed /= uint64(len(all) - i)
	}
	return string(all[:12])
}

// luhn returns the digit that makes number, digits, a card's.
func luhn(number string) string {
	sum := 0
	for i := range number {
		d := int(number[len(number)-1-i] - '0')
		if i%2 == 0 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return string(rune('0' + (10-sum%10)%10))
}
