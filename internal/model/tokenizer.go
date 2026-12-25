package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// pair is two adjacent tokens that may merge into one.
type pair struct{ left, right int32 }

// merge is the outcome of merging a pair. Lower ranks merge first.
type merge struct{ rank, id int32 }

// tokenizer is a byte-level BPE tokenizer: text is split into words, words into
// bytes, and adjacent pieces are merged in the learned order.
type tokenizer struct {
	bytes  [256]int32
	merges map[pair]merge

	cls, sep, pad int32
}

// tokenizerSpec is the part of a tokenizer.json file that matters here.
type tokenizerSpec struct {
	Normalizer struct {
		Type string `json:"type"`
	} `json:"normalizer"`
	PreTokenizer struct {
		Type           string `json:"type"`
		AddPrefixSpace bool   `json:"add_prefix_space"`
	} `json:"pre_tokenizer"`
	AddedTokens []struct {
		ID      int32  `json:"id"`
		Content string `json:"content"`
	} `json:"added_tokens"`
	Model struct {
		Type   string           `json:"type"`
		Vocab  map[string]int32 `json:"vocab"`
		Merges [][2]string      `json:"merges"`
	} `json:"model"`
}

// newTokenizer builds a tokenizer from a tokenizer.json file.
func newTokenizer(data []byte) (*tokenizer, error) {
	var spec tokenizerSpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("failed to parse the tokenizer: %w", err)
	}
	if spec.Model.Type != "BPE" || spec.PreTokenizer.Type != "ByteLevel" ||
		spec.PreTokenizer.AddPrefixSpace || spec.Normalizer.Type != "NFC" {
		return nil, errors.New("unsupported tokenizer: expected byte-level BPE over NFC text")
	}

	t := &tokenizer{merges: make(map[pair]merge, len(spec.Model.Merges))}
	for b := range 256 {
		id, ok := spec.Model.Vocab[string(byteSymbol(byte(b)))]
		// Valid UTF-8, which is all encode works on, never contains these.
		impossible := b == 0xC0 || b == 0xC1 || b >= 0xF5
		if !ok && !impossible {
			return nil, fmt.Errorf("unsupported tokenizer: no token for byte %#02x", b)
		}
		t.bytes[b] = id
	}
	for rank, m := range spec.Model.Merges {
		left, okLeft := spec.Model.Vocab[m[0]]
		right, okRight := spec.Model.Vocab[m[1]]
		id, okBoth := spec.Model.Vocab[m[0]+m[1]]
		if !okLeft || !okRight || !okBoth {
			return nil, fmt.Errorf("unsupported tokenizer: merge %d is not in the vocabulary", rank)
		}
		t.merges[pair{left, right}] = merge{rank: int32(rank), id: id} //nolint:gosec // about 50,000 merges
	}

	special := map[string]*int32{"[CLS]": &t.cls, "[SEP]": &t.sep, "[PAD]": &t.pad}
	for _, added := range spec.AddedTokens {
		if id, ok := special[added.Content]; ok {
			*id = added.ID
			delete(special, added.Content)
		}
	}
	if len(special) > 0 {
		return nil, errors.New("unsupported tokenizer: a special token is missing")
	}
	return t, nil
}

// byteSymbol returns the character a byte is written as in the vocabulary.
// Printable bytes stand for themselves; the others are shifted past U+00FF.
func byteSymbol(b byte) rune {
	printable := func(b byte) bool {
		return '!' <= b && b <= '~' || 0xA1 <= b && b <= 0xAC || b >= 0xAE
	}
	if printable(b) {
		return rune(b)
	}
	shift := rune(0)
	for c := range b {
		if !printable(c) {
			shift++
		}
	}
	return 256 + shift
}

// encode returns the token ids of a text, framed by the start and end tokens
// and cut to at most limit ids.
//
// Text that spells out a special token stays ordinary text: requests are
// written by strangers and must not be able to forge the frame.
func (t *tokenizer) encode(text string, limit int) []int32 {
	ids := make([]int32, 1, limit)
	ids[0] = t.cls
	text = norm.NFC.String(strings.ToValidUTF8(text, "\uFFFD"))
	var word []int32
	for text != "" && len(ids) < limit-1 {
		n := nextWord(text)
		word = word[:0]
		for i := range n {
			word = append(word, t.bytes[text[i]])
		}
		ids = append(ids, t.mergeWord(word)...)
		text = text[n:]
	}
	if len(ids) > limit-1 {
		ids = ids[:limit-1]
	}
	return append(ids, t.sep)
}

// mergeWord merges adjacent pieces of a word in place, lowest rank first.
func (t *tokenizer) mergeWord(word []int32) []int32 {
	for len(word) > 1 {
		best, at := merge{rank: -1}, 0
		for i := range len(word) - 1 {
			if m, ok := t.merges[pair{word[i], word[i+1]}]; ok && (best.rank < 0 || m.rank < best.rank) {
				best, at = m, i
			}
		}
		if best.rank < 0 {
			break
		}
		word[at] = best.id
		word = append(word[:at+1], word[at+2:]...)
	}
	return word
}

// charClass is how the word splitter sees a character.
type charClass int

const (
	classSpace charClass = iota
	classLetter
	classNumber
	classOther
)

// classOf returns the class of the first character of s and its length.
func classOf(s string) (class charClass, size int) {
	r, size := utf8.DecodeRuneInString(s)
	switch {
	case unicode.IsSpace(r):
		return classSpace, size
	case unicode.IsLetter(r):
		return classLetter, size
	case unicode.IsNumber(r):
		return classNumber, size
	default:
		return classOther, size
	}
}

// maxWord bounds a word in bytes, because merging is quadratic in its length.
// It is generous on purpose: a long path traversal is one word, and cutting it
// would change what the model sees.
const maxWord = 512

// nextWord returns the length of the first word of a non-empty text. A word is
// an English contraction suffix, or a run of letters, of numbers or of other
// characters with at most one leading space, or a run of white space that
// leaves its last space to the word that follows.
func nextWord(s string) int {
	if s[0] == '\'' {
		for _, suffix := range []string{"'s", "'t", "'re", "'ve", "'m", "'ll", "'d"} {
			if strings.HasPrefix(s, suffix) {
				return len(suffix)
			}
		}
	}

	class, n := classOf(s)
	if class == classSpace {
		if s[0] == ' ' && len(s) > 1 {
			if next, size := classOf(s[1:]); next != classSpace {
				return run(s, 1+size, next)
			}
		}
		end := run(s, n, classSpace)
		_, last := utf8.DecodeLastRuneInString(s[:end])
		if end < len(s) && end > last {
			return end - last
		}
		return end
	}
	return run(s, n, class)
}

// run extends a word ending at n over the following characters of one class.
func run(s string, n int, class charClass) int {
	for n < len(s) && n < maxWord {
		next, size := classOf(s[n:])
		if next != class {
			break
		}
		n += size
	}
	return n
}
