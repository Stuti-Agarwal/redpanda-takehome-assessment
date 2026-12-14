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

// inline elements render inside a word: a tag boundary there is not a word
// boundary ("5.3<b>.50</b>" reads "5.3.50"). Every other tag, start, end or
// self-closing (br, p, li, td, div, unknown tags), separates words.
var inline = map[string]bool{
	"a": true, "abbr": true, "b": true, "bdi": true, "bdo": true, "cite": true,
	"code": true, "data": true, "del": true, "dfn": true, "em": true, "font": true,
	"i": true, "ins": true, "kbd": true, "mark": true, "q": true, "s": true,
	"samp": true, "small": true, "span": true, "strong": true, "sub": true,
	"sup": true, "time": true, "tt": true, "u": true, "var": true, "wbr": true,
}

// HTMLToText returns the visible text of an HTML document.
func HTMLToText(r io.Reader) (string, error) {
	var b strings.Builder
	z := html.NewTokenizer(r)
	depth := 0 // >0 while inside a skipped element
	var last html.TokenType
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			if err := z.Err(); err != io.EOF {
				return "", err
			}
			return b.String(), nil
		case html.StartTagToken, html.EndTagToken, html.SelfClosingTagToken:
			raw, _ := z.TagName()
			name := string(raw)
			switch {
			case tt == html.StartTagToken && skipped[name]:
				depth++
			case tt == html.EndTagToken && skipped[name] && depth > 0:
				depth--
			}
			// Adjacent inline siblings ("<span>2.4.1</span><span>2.5.3</span>",
			// badge lists) are kept apart too: merging them invents a version.
			if !inline[name] || (tt == html.StartTagToken && last == html.EndTagToken) {
				b.WriteByte(' ') // keep "2.4.1<br>2.5.3" from reading "2.4.12.5.3"
			}
			last = tt
		case html.TextToken:
			last = tt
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
