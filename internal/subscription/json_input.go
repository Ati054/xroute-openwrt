package subscription

import (
	"bytes"
	"encoding/json"
	"regexp"
)

var jsonTrailingComma = regexp.MustCompile(`,[\t\r\n ]*[}\]]`)

// connectionJSON accepts comments and trailing commas in exported Xray files.
// Leave invalid input unchanged so the regular decoder can reject it.
func connectionJSON(text []byte) []byte {
	if len(text) == 0 || (text[0] != '{' && text[0] != '[' && text[0] != '/') ||
		(!bytes.Contains(text, []byte("//")) && !bytes.Contains(text, []byte("/*")) && !jsonTrailingComma.Match(text)) || json.Valid(text) {
		return text
	}
	out := make([]byte, 0, len(text))
	quoted := false
	last, previous := -1, -1
	for i := 0; i < len(text); i++ {
		b := text[i]
		if quoted {
			out = append(out, b)
			if b == '\\' && i+1 < len(text) {
				i++
				out = append(out, text[i])
			} else if b == '"' {
				quoted = false
				last = len(out) - 1
			}
			continue
		}
		if b == '/' && i+1 < len(text) {
			switch text[i+1] {
			case '/':
				end := bytes.IndexAny(text[i+2:], "\r\n")
				if end < 0 {
					i = len(text)
				} else {
					i += 2 + end
				}
				out = append(out, ' ')
				continue
			case '*':
				end := bytes.Index(text[i+2:], []byte("*/"))
				if end < 0 {
					return text
				}
				i += 3 + end
				out = append(out, ' ')
				continue
			}
		}
		if (b == '}' || b == ']') && last >= 0 && out[last] == ',' && previous >= 0 &&
			out[previous] != '{' && out[previous] != '[' && out[previous] != ',' {
			out[last] = ' '
		}
		if b == '"' {
			quoted = true
		}
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			previous, last = last, len(out)
		}
		out = append(out, b)
	}
	out = bytes.TrimSpace(out)
	if json.Valid(out) {
		return out
	}
	return text
}
