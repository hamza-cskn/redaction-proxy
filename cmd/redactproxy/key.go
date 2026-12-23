package main

import (
	"errors"
	"fmt"
	"io"

	"redactproxy/internal/launch"
)

// keyCmd takes the model's key out of the computer's keychain, where launch
// put it when the user said so.
func keyCmd(args []string, out io.Writer, v launch.Vault) error {
	if len(args) != 1 || args[0] != "forget" {
		return errors.New("there is one thing to do with the kept model key: redactproxy key forget")
	}
	was, err := launch.ForgetModelKey(v)
	switch {
	case err != nil:
		return err
	case was:
		fmt.Fprintln(out, "The model's key is forgotten. A sandbox that runs has it until it is stopped; the next start asks for one.")
	default:
		fmt.Fprintln(out, "There is no model key in this computer's keychain.")
	}
	return nil
}
