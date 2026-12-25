package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/marker"
)

// Behaviour of email addresses. The helpers are in behavior_url_test.go.

// emailFound wants exactly the address redacted as an email, and the text
// around it readable.
func emailFound(name, text, addr string) urlCase {
	i := strings.Index(text, addr)
	c := urlRedact(name, text, addr).span(addr, marker.Email)
	if before := text[:i]; before != "" {
		c = c.keeps(before)
	}
	if after := text[i+len(addr):]; after != "" {
		c = c.keeps(after)
	}
	return c
}

// A person's address is personal data, whatever stands around it.
func TestBehaviorEmailShapes(t *testing.T) {
	longLocal := strings.Repeat("first.last-", 5) + "end" // 58 characters
	longDomain := strings.Repeat("dept.", 8) + "acme-tools.io"
	cases := []urlCase{
		emailFound("plain", "contact alice.smith@acme-tools.io today", "alice.smith@acme-tools.io"),
		emailFound("alone in the text", "alice@acme-tools.io", "alice@acme-tools.io"),
		emailFound("plus addressing", "to alice+billing@acme-tools.io", "alice+billing@acme-tools.io"),
		emailFound("subdomains", "to bob@mail.eu.acme-tools.co.uk now", "bob@mail.eu.acme-tools.co.uk"),
		emailFound("uppercase", "to Alice.Smith@ACME-TOOLS.IO now", "Alice.Smith@ACME-TOOLS.IO"),
		emailFound("digits, underscore and hyphen", "to bob_j-99@acme-tools.io now", "bob_j-99@acme-tools.io"),
		emailFound("one letter local part", "to a@acme-tools.io now", "a@acme-tools.io"),
		emailFound("long new TLD", "to alice@acme.photography now", "alice@acme.photography"),
		emailFound("punycode domain", "to alice@xn--mnchen-3ya.de now", "alice@xn--mnchen-3ya.de"),
		emailFound("long local part", "to "+longLocal+"@acme-tools.io now", longLocal+"@acme-tools.io"),
		emailFound("long domain", "to alice@"+longDomain+" now", "alice@"+longDomain),
		emailFound("local part of 300 characters", "to "+strings.Repeat("ab1.", 75)+"x@acme-tools.io now", strings.Repeat("ab1.", 75)+"x@acme-tools.io"),
		emailFound("angle brackets", "From: <alice@acme-tools.io>", "alice@acme-tools.io"),
		emailFound("display name and angle brackets", `To: "Alice Smith" <alice@acme-tools.io>, bob`, "alice@acme-tools.io"),
		emailFound("mailto link", "write to mailto:alice@acme-tools.io please", "alice@acme-tools.io"),
		emailFound("mailto link with a subject", `<a href="mailto:alice@acme-tools.io?subject=Hi">mail</a>`, "alice@acme-tools.io"),
		emailFound("markdown mailto link", "[mail me](mailto:alice@acme-tools.io)", "alice@acme-tools.io"),
		emailFound("double quotes", `email = "alice@acme-tools.io"`, "alice@acme-tools.io"),
		emailFound("single quotes", `email = 'alice@acme-tools.io'`, "alice@acme-tools.io"),
		emailFound("backticks", "set `alice@acme-tools.io` as owner", "alice@acme-tools.io"),
		emailFound("parentheses", "Alice (alice@acme-tools.io) wrote", "alice@acme-tools.io"),
		emailFound("square brackets", "owners: [alice@acme-tools.io]", "alice@acme-tools.io"),
		emailFound("yaml value", "owner: alice@acme-tools.io\n", "alice@acme-tools.io"),
		emailFound("csv field", "1,Alice,alice@acme-tools.io,admin", "alice@acme-tools.io"),
		emailFound("sql literal", "WHERE email='alice@acme-tools.io';", "alice@acme-tools.io"),
		emailFound("log line", "2026-01-02 login failed for alice@acme-tools.io from gateway", "alice@acme-tools.io"),
		emailFound("after a key and equals", "user=alice@acme-tools.io&next=/", "alice@acme-tools.io"),
		emailFound("after a URL with a port", "http://localhost:8080 (contact dev@acme-tools.io)", "dev@acme-tools.io"),
		emailFound("fediverse handle", "follow @alice@social.acme-tools.io", "alice@social.acme-tools.io"),
		emailFound("github noreply address with a user name", "12345+alice@users.noreply.github.com", "12345+alice@users.noreply.github.com"),
		emailFound("git author line under the default profile", "Author: Alice <alice@acme-tools.io>", "alice@acme-tools.io"),
		emailFound("local part is all digits", "to 5551234@acme-tools.io now", "5551234@acme-tools.io"),
		emailFound("local part with percent", "to alice%sales@acme-tools.io now", "alice%sales@acme-tools.io"),
		emailFound("local part with a percent-escaped dot", "to alice%2esmith@acme-tools.io now", "alice%2esmith@acme-tools.io"),
		emailFound("local part with a percent-escaped hyphen", "to alice%2dsmith@acme-tools.io now", "alice%2dsmith@acme-tools.io"),
		emailFound("route over another host", "to alice%shop.example.net@acme-tools.io now", "alice%shop.example.net@acme-tools.io"),
		// The mailbox is alice.smith's, whatever number a program puts there.
		emailFound("field of a format as the tag", `Sprintf("alice.smith+%d@acme-tools.io", i)`, "alice.smith+%d@acme-tools.io"),
		urlRedact("variable as the tag", "to alice.smith+$i@acme-tools.io now", "acme-tools.io"),
		emailFound("field of a format before it", `Sprintf("%s alice@acme-tools.io", s)`, "alice@acme-tools.io"),
		emailFound("name with a dot behind a dollar sign", "to $alice.smith@acme-tools.io now", "alice.smith@acme-tools.io"),
		emailFound("apostrophe in the local part", "to pat.o'brien@acme-tools.io now", "pat.o'brien@acme-tools.io").leak(),
		urlRedact("list without spaces", "cc=alice@acme-tools.io,bob@acme-tools.io;carol@acme-tools.io", "alice@acme-tools.io", "bob@acme-tools.io", "carol@acme-tools.io").
			span("alice@acme-tools.io", marker.Email).span("bob@acme-tools.io", marker.Email).span("carol@acme-tools.io", marker.Email),
		// Country domains that are spelled like a file extension.
		emailFound("moldovan domain", "to ion.popa@posta-acme.md now", "ion.popa@posta-acme.md").leak(),
		emailFound("serbian domain", "to ana.jovic@posta-acme.rs now", "ana.jovic@posta-acme.rs").leak(),
		emailFound("paraguayan domain", "to luz.rojas@correo-acme.py now", "luz.rojas@correo-acme.py").leak(),
		// A URL earlier in the same run of characters must not hide the address.
		emailFound("after a URL in the same csv line", "7,https://acme-tools.io/u/7,alice.smith@acme-tools.io,admin", "alice.smith@acme-tools.io").leak(),
		// Debatable: git@ is skipped for SSH remotes, but it can be a mailbox.
		emailFound("mailbox named git", "send patches to git@acme-tools.io please", "git@acme-tools.io").leak(),
		// Unusual forms.
		emailFound("quoted local part", `to "john doe"@acme-tools.io now`, `"john doe"@acme-tools.io`).leak(),
		emailFound("unicode local part", "to müller@acme-tools.io now", "müller@acme-tools.io").leak(),
		emailFound("unicode local part, last letter", "to josé@acme-tools.io now", "josé@acme-tools.io").leak(),
		emailFound("unicode domain", "to jose@münchen-tools.de now", "jose@münchen-tools.de").leak(),
		emailFound("all unicode", "to 用户@例子.公司 now", "用户@例子.公司").leak(),
		urlRedact("domain literal", "to alice@[52.14.23.9] now", "52.14.23.9").span("52.14.23.9", marker.IP),
		// In a URL the "@" rule for userinfo must not hide a real address.
		emailFound("in a URL query", "GET https://app.acme-tools.io/users?email=alice.smith@acme-tools.io&x=1", "alice.smith@acme-tools.io").leak(),
		emailFound("in a URL path", "https://lists.example.org/unsubscribe/alice.smith@acme-tools.io", "alice.smith@acme-tools.io").leak(),
		emailFound("in a file URL", "file:///home/u/mail/alice.smith@acme-tools.io.eml", "alice.smith@acme-tools.io").leak(),
	}
	for _, p := range []string{".", ",", ";", ":", "!", "?", ")", "]", ">", "\"", "'", "…", "/"} {
		cases = append(cases, emailFound("followed by "+p, "ask alice@acme-tools.io"+p+" Then go on", "alice@acme-tools.io"))
	}
	urlRun(t, cases)
}

// An address written so that a pattern doesn't see it. The mechanical
// encodings should be decoded. The spelled-out forms can't be told from
// prose without a list of the user's own addresses: declared secrets are
// the tool for those.
func TestBehaviorEmailObfuscated(t *testing.T) {
	urlRun(t, []urlCase{
		urlRedact("percent-escaped at sign in a query", "https://app.example.org/u?email=alice.smith%40acme-tools.io", "alice.smith", "acme-tools.io").leak(),
		urlRedact("percent-escaped plus and at sign", "email=alice.smith%2Bnews%40acme-tools.io", "alice.smith", "acme-tools.io"),
		urlRedact("html entity for the at sign", "<td>alice.smith&#64;acme-tools.io</td>", "alice.smith", "acme-tools.io").leak(),
		urlRedact("named html entity", "alice.smith&commat;acme-tools.io", "alice.smith", "acme-tools.io").leak(),
		urlRedact("json unicode escape in a json document", `{"mail": "alice.smith\u0040acme-tools.io"}`, "alice.smith", "acme-tools.io"),
		urlRedact("json unicode escape in plain text", `mail: alice.smith\u0040acme-tools.io`, "alice.smith", "acme-tools.io").leak(),
		urlRedact("fullwidth at sign", "alice.smith＠acme-tools.io", "alice.smith", "acme-tools.io").leak(),
		urlRedact("bracketed dot", "alice.smith@acme-tools[.]io", "alice.smith", "acme-tools").leak(),
		urlRedact("at in parentheses", "alice.smith(at)acme-tools.io", "alice.smith", "acme-tools.io").leak(),
		urlRedact("at in brackets, dot in brackets", "alice.smith [at] acme-tools [dot] io", "alice.smith", "acme-tools").leak(),
		urlRedact("the words at and dot", "alice.smith at acme-tools dot io", "alice.smith", "acme-tools").leak(),
		urlRedact("spaces around the at sign", "alice.smith @ acme-tools.io", "alice.smith", "acme-tools.io").leak(),
		urlRedact("zero-width space inside", "alice.smith@acme-​tools.io", "alice.smith", "acme-").leak(),
		urlRedact("base64 of an address", "bWFpbDogYWxpY2Uuc21pdGhAYWNtZS10b29scy5pbw", "bWFpbDogYWxpY2Uuc21pdGhAYWNtZS10b29scy5pbw"),
	})
}

// Addresses that are not a person's: kept, so the agent can read them.
func TestBehaviorEmailNotPersonal(t *testing.T) {
	urlRun(t, []urlCase{
		urlKeep("no TLD, localhost", "mail from root@localhost bounced"),
		urlKeep("no TLD, single label", "cron: admin@mailserver postmaster@mx1"),
		urlKeep("example.com", "e.g. user@example.com or jane@example.org, bob@example.net"),
		// RFC 2606 reserves the names under example.com too.
		urlKeep("subdomain of example.com", "e.g. user@mail.example.com").fp(),
		urlKeep("reserved TLDs", "a@corp.example b@host.invalid c@app.test d@x.localhost"),
		urlKeep("noreply", "From: noreply@acme-tools.io and no-reply@acme-tools.io"),
		// Debatable: the same kind of role address under other spellings.
		urlKeep("noreply, other spellings", "From: donotreply@acme-tools.io, do-not-reply@acme-tools.io, no_reply@acme-tools.io").fp(),
		urlKeep("claude co-author trailer", "Co-Authored-By: Claude <noreply@anthropic.com>"),
		urlKeep("github actions bot", "41898282+github-actions[bot]@users.noreply.github.com"),
		// Debatable: placeholders from documentation, not anyone's address.
		urlKeep("placeholder addresses", "Enter you@yourcompany.com or name@domain.com or email@email.com").fp(),
		urlKeep("template in the local part", "${USER}@acme-tools.io and {{ user }}@acme-tools.io and %s@acme-tools.io"),
		// go vet stops a build whose format has lost its verb.
		urlKeep("field of a format", `fmt.Sprintf("user%v@acme-tools.io", i)`), // gothinkster/golang-gin-realworld-example-app
		urlKeep("other verbs", `"test%d@acme-tools.io", "u%[1]d@acme-tools.io", "n%03d@acme-tools.io", "%1$s@acme-tools.io", "%(name)s@acme-tools.io", "u%ld@acme-tools.io"`),
		urlKeep("field and more of the name", `"%s.%s@acme-tools.io", "%s-x@acme-tools.io", "u%d_a@acme-tools.io"`),
		urlKeep("variables", "$USER@acme-tools.io user$i@acme-tools.io %USERNAME%@acme-tools.io"),
		urlKeep("variables behind a tag's sign", "${ID}+$ACTOR@acme-tools.io $ID+$ACTOR@acme-tools.io"),
		urlKeep("template in the domain", "alice@${MAIL_DOMAIN} and alice@{{ domain }}"),
		urlKeep("validation regex", `^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`),
		// The host is a secret, the mailbox name isn't.
		urlRedact("address on an internal host", "alerts go to postmaster@mx.internal", "mx.internal"),
		urlRedact("address on a declared domain", "alerts go to oncall@acme-payments.io", "acme-payments.io").declared("acme-payments.io"),
	})
}

// Git authorship output (git log, blame, show): the author and committer
// addresses are exempt, so the agent can work with history. Nothing else is.
func TestBehaviorEmailAuthorship(t *testing.T) {
	a := ProfileAuthorship
	urlRun(t, []urlCase{
		urlKeep("author line", "commit 1a2b3c4\nAuthor: Alice Smith <alice@acme-tools.io>\nDate:   Mon Jan 5 10:00:00 2026 +0100\n").prof(a),
		urlKeep("committer line", "Commit:     Bob <bob@acme-tools.io>\nCommitDate: Mon Jan 5 10:00:00 2026 +0100\n").prof(a),
		urlKeep("trailers", "    Signed-off-by: Alice <alice@acme-tools.io>\n    Co-authored-by: Bob <bob@acme-tools.io>\n    Reviewed-by: Carol <carol@acme-tools.io>\n").prof(a),
		urlKeep("blame line", "^1a2b3c4 (<alice@acme-tools.io> 2026-01-05 10:00:00 +0100  12) func main() {").prof(a),
		urlKeep("format with only addresses", "alice@acme-tools.io\nbob@acme-tools.io\n").prof(a),
		urlKeep("shortlog", "    42\tAlice Smith <alice@acme-tools.io>\n").prof(a),
		urlRedact("password in a diff under the authorship profile", "Author: Alice <alice@acme-tools.io>\n\n+DB_URL="+urlDSN(urlPw)+"\n", urlPw).prof(a).span(urlPw, marker.Password).keeps("<alice@acme-tools.io>"),
		urlRedact("address in an author line on an internal host", "Author: CI <ci@build.internal>\n", "build.internal").prof(a),
		urlRedact("phone number next to the author", "Author: Alice <alice@acme-tools.io>\n\n    call +1 415 555 2671\n", "+1 415 555 2671").prof(a).keeps("<alice@acme-tools.io>"),
		// The exemption is for authorship, not for data in the diff: a
		// customer list added by a commit is personal data.
		urlRedact("address in a diff body", "Author: Alice <alice@acme-tools.io>\n\n+customer,jane.roe@customer-mail.io,gold\n", "jane.roe@customer-mail.io").prof(a).keeps("<alice@acme-tools.io>").leak(),
		urlRedact("address in a commit message body", "Author: Alice <alice@acme-tools.io>\n\n    Reported by jane.roe@customer-mail.io on the hotline\n", "jane.roe@customer-mail.io").prof(a).keeps("<alice@acme-tools.io>").leak(),
	})
}
