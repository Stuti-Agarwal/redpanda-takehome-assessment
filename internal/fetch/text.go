// HTMLToText: walk the HTML tokens, skip script/style/navigation, keep visible text.
// Sanitize: strip control and invisible characters and cap the length before text reaches a prompt.
// No network or state; pure functions.

package fetch

import (
	"io"
	"strings"
	"unicode"

	"golang.org/x/net/html"
)

// skipped elements never hold advisory content.
var skipped = map[string]bool{
	"script": true, "style": true, "noscript": true, "template": true,
	"svg": true, "nav": true, "header": true, "footer": true, "form": true,
}

// HTMLToText returns the visible text of an HTML document.
func HTMLToText(r io.Reader) (string, error) {
	var b strings.Builder
	z := html.NewTokenizer(r)
	depth := 0 // >0 while inside a skipped element
	for {
		switch z.Next() {
		case html.ErrorToken:
			if err := z.Err(); err != io.EOF {
				return "", err
			}
			return b.String(), nil
		case html.StartTagToken:
			name, _ := z.TagName()
			if skipped[string(name)] {
				depth++
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if skipped[string(name)] && depth > 0 {
				depth--
			}
			b.WriteByte(' ') // keep words in adjacent elements apart
		case html.TextToken:
			if depth == 0 {
				b.Write(z.Text())
			}
		}
	}
}

// Sanitize makes fetched text safe to place in a prompt and to store. It
// removes characters that are invisible to a human reviewer but visible to a
// model (zero-width and bidirectional controls, which can hide
// instructions), collapses whitespace and cuts the text to maxLen runes.
func Sanitize(s string, maxLen int) string {
	var b strings.Builder
	space := true // drops leading whitespace
	n := 0
	for _, r := range s {
		if n >= maxLen {
			break
		}
		switch {
		case unicode.IsSpace(r):
			if !space {
				b.WriteByte(' ')
				n++
			}
			space = true
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == unicode.ReplacementChar:
			// dropped
		default:
			b.WriteRune(r)
			n++
			space = false
		}
	}
	return strings.TrimSpace(b.String())
}
