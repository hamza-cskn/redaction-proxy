package redis

import (
	"bytes"
	"errors"
	"slices"
	"strconv"
)

// A command the login reads is bounded as a Redis server bounds what a
// client sends before it has authenticated: ten arguments of 16 KiB.
const (
	maxArgs = 10
	maxArg  = 16 << 10
)

var errSyntax = errors.New("redis: not a command the login reads")

// command reads one command from the front of b as a client sends it in
// RESP: an array of bulk strings, "*<n>\r\n" and n times
// "$<len>\r\n<bytes>\r\n". It returns the arguments and the command's
// length in bytes. A length of zero with no error: b is the beginning of
// a command, and more is needed. errSyntax: b does not begin with a
// command within the bounds, however it goes on. Nothing is taken
// loosely: what this reads as a command, a server reads as the same one.
func command(b []byte) (args [][]byte, n int, err error) {
	count, n, err := header(b, '*', maxArgs)
	if n == 0 || err != nil {
		return nil, 0, err
	}
	if count == 0 {
		return nil, 0, errSyntax
	}
	for range count {
		size, h, err := header(b[n:], '$', maxArg)
		if h == 0 || err != nil {
			return nil, 0, err
		}
		n += h
		if rest := b[n:]; len(rest) < size+2 {
			if len(rest) > size && rest[size] != '\r' {
				return nil, 0, errSyntax
			}
			return nil, 0, nil
		} else if rest[size] != '\r' || rest[size+1] != '\n' {
			return nil, 0, errSyntax
		}
		args = append(args, b[n:n+size])
		n += size + 2
	}
	return args, n, nil
}

// header reads "<typ><number>\r\n" from the front of b: the number, at
// most max and written without a sign or a leading zero, and the line's
// length; zero if the line is not whole yet.
func header(b []byte, typ byte, max int) (v, n int, err error) {
	if len(b) == 0 {
		return 0, 0, nil
	}
	if b[0] != typ {
		return 0, 0, errSyntax
	}
	i := 1
	for ; i < len(b) && b[i] >= '0' && b[i] <= '9'; i++ {
		if v = v*10 + int(b[i]-'0'); v > max || (i > 1 && b[1] == '0') {
			return 0, 0, errSyntax
		}
	}
	switch {
	case i == len(b):
		return 0, 0, nil
	case i == 1 || b[i] != '\r':
		return 0, 0, errSyntax
	case i+1 == len(b):
		return 0, 0, nil
	case b[i+1] != '\n':
		return 0, 0, errSyntax
	}
	return v, i + 2, nil
}

// encode writes a command as command reads it.
func encode(args [][]byte) []byte {
	out := append([]byte{'*'}, strconv.Itoa(len(args))...)
	for _, a := range args {
		out = append(append(out, "\r\n$"...), strconv.Itoa(len(a))...)
		out = append(append(out, "\r\n"...), a...)
	}
	return append(out, "\r\n"...)
}

// is reports whether a command's or an option's name is the given one;
// a server reads them in either case.
func is(arg []byte, name string) bool { return bytes.EqualFold(arg, []byte(name)) }

// setup are the commands a client sets its connection up with, before the
// first one of its work: the two that log in, and what the client
// libraries send before, between and after them (redis-py, node-redis,
// ioredis, go-redis, Jedis, redis-cli).
var setup = []string{"AUTH", "HELLO", "CLIENT", "SELECT", "PING", "ECHO", "INFO", "COMMAND", "READONLY", "READWRITE"}

func isSetup(name []byte) bool {
	return slices.ContainsFunc(setup, func(s string) bool { return is(name, s) })
}

// passwordArg is the index of the password in a command that logs in,
// read as the server reads it: the last argument of "AUTH [user]
// password", or the second after the AUTH of "HELLO 2|3 [AUTH user
// password] [SETNAME name]". -1: the command is another, or one the
// server would not log in with. Then it goes on as it is: a server that
// answers a command it refuses may quote the arguments in its error.
func passwordArg(args [][]byte) int {
	switch {
	case is(args[0], "AUTH") && (len(args) == 2 || len(args) == 3):
		return len(args) - 1
	case is(args[0], "HELLO") && len(args) > 2 && (string(args[1]) == "2" || string(args[1]) == "3"):
		at := -1
		for i := 2; i < len(args); {
			switch {
			case is(args[i], "AUTH") && len(args)-i > 2 && at < 0:
				at = i + 2
				i += 3
			case is(args[i], "SETNAME") && len(args)-i > 1:
				i += 2
			default:
				return -1
			}
		}
		return at
	}
	return -1
}
