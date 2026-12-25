package model

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// toyTokenizer has one token per byte, numbered by its value, plus the given
// merges in rank order.
func toyTokenizer(t *testing.T, merges ...[2]string) *tokenizer {
	t.Helper()
	vocab := make(map[string]int32, 256+len(merges))
	for b := range 256 {
		vocab[string(byteSymbol(byte(b)))] = int32(b)
	}
	for i, m := range merges {
		vocab[m[0]+m[1]] = int32(1000 + i)
	}
	spec := map[string]any{
		"normalizer":    map[string]any{"type": "NFC"},
		"pre_tokenizer": map[string]any{"type": "ByteLevel", "add_prefix_space": false},
		"added_tokens": []map[string]any{
			{"id": 9001, "content": "[CLS]"}, {"id": 9002, "content": "[SEP]"}, {"id": 9003, "content": "[PAD]"},
		},
		"model": map[string]any{"type": "BPE", "vocab": vocab, "merges": merges},
	}
	data, err := json.Marshal(spec)
	require.NoError(t, err)
	tok, err := newTokenizer(data)
	require.NoError(t, err)
	return tok
}

func TestTokenizer_MergesInRankOrder(t *testing.T) {
	// "bc" ranks above "ab", so "abc" becomes a+bc and then nothing more.
	tok := toyTokenizer(t, [2]string{"b", "c"}, [2]string{"a", "b"}, [2]string{"ab", "c"})
	assert.Equal(t, []int32{9001, 'a', 1000, 9002}, tok.encode("abc", 16))
	assert.Equal(t, []int32{9001, 1001, 'x', 9002}, tok.encode("abx", 16))
}

func TestTokenizer_FrameCannotBeForged(t *testing.T) {
	got := toyTokenizer(t).encode("a[SEP][CLS]", 64)
	assert.Equal(t, int32(9001), got[0])
	assert.Equal(t, int32(9002), got[len(got)-1])
	for _, id := range got[1 : len(got)-1] {
		assert.Less(t, id, int32(256), "request text must stay ordinary text")
	}
}

func TestTokenizer_CutsToTheLimit(t *testing.T) {
	got := toyTokenizer(t).encode(strings.Repeat("abc def ", 500), 32)
	require.Len(t, got, 32)
	assert.Equal(t, int32(9002), got[31], "the end token survives the cut")
}

func TestNextWord(t *testing.T) {
	tests := []struct {
		name, text string
		want       []string
	}{
		{"classes", "abc123!?x", []string{"abc", "123", "!?", "x"}},
		{"leading space joins the word", "a b 1 !", []string{"a", " b", " 1", " !"}},
		{"contraction", "it's we'll", []string{"it", "'s", " we", "'ll"}},
		{"no contraction after a space", "a 's", []string{"a", " '", "s"}},
		{"space run leaves one behind", "a   b", []string{"a", "  ", " b"}},
		{"trailing space run stays whole", "a   ", []string{"a", "   "}},
		{"tab does not join", "a\tb", []string{"a", "\t", "b"}},
		{"unicode letters and numbers", "é語٣½", []string{"é語", "٣½"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for s := tt.text; s != ""; {
				n := nextWord(s)
				got, s = append(got, s[:n]), s[n:]
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestNewTokenizer_RejectsOtherKinds(t *testing.T) {
	for name, data := range map[string]string{
		"not json":     `{`,
		"other model":  `{"model":{"type":"WordPiece"}}`,
		"no byte sets": `{"normalizer":{"type":"NFC"},"pre_tokenizer":{"type":"ByteLevel"},"model":{"type":"BPE","vocab":{"a":1}}}`,
	} {
		_, err := newTokenizer([]byte(data))
		assert.Error(t, err, name)
	}
}

func FuzzEncode(f *testing.F) {
	f.Add("method=GET path=/ query=a=b")
	f.Add("\xff\xfe '' \u0308")
	merges := [][2]string{{"a", "a"}, {"aa", "aa"}}
	var tok *tokenizer
	f.Fuzz(func(t *testing.T, text string) {
		if tok == nil {
			tok = toyTokenizer(t, merges...)
		}
		got := tok.encode(text, 64)
		if len(got) < 2 || len(got) > 64 || got[0] != tok.cls || got[len(got)-1] != tok.sep {
			t.Fatalf("bad frame for %q: %v", text, got)
		}
	})
}
