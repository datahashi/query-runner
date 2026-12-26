package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
)

// decodeRequest reads one request line. Numbers keep their text until bound: as float64 an
// integer past 2^53, or a long decimal, would reach the warehouse as another value.
func decodeRequest(line []byte) (request, error) {
	var req request
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&req); err != nil {
		return request{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return request{}, errors.New("text after the request")
	}
	for i := range req.Args {
		req.Args[i] = bindArg(req.Args[i])
	}
	return req, nil
}

// requestID is the id of a line decodeRequest refused, 0 when even that cannot be read.
func requestID(line []byte) uint64 {
	var head struct {
		ID uint64 `json:"id"`
	}
	_ = json.Unmarshal(line, &head)
	return head.ID
}

func bindArg(v any) any {
	switch t := v.(type) {
	case json.Number:
		return bindNumber(t.String())
	case []any:
		for i := range t {
			t[i] = bindArg(t[i])
		}
	case map[string]any:
		for k := range t {
			t[k] = bindArg(t[k])
		}
	}
	return v
}

// bindNumber gives an int64, or a float64 that says exactly what was sent, or else the text
// itself, which the warehouse parses without loss.
func bindNumber(text string) any {
	if i, err := strconv.ParseInt(text, 10, 64); err == nil {
		return i
	}
	if !strings.ContainsAny(text, ".eE") {
		return text
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil || decimalKey(strconv.FormatFloat(f, 'g', -1, 64)) != decimalKey(text) {
		return text
	}
	return f
}

// decimalKey is the same for two spellings of one decimal value.
func decimalKey(text string) string {
	sign := ""
	if rest, ok := strings.CutPrefix(text, "-"); ok {
		sign, text = "-", rest
	}
	exponent := 0
	if at := strings.IndexAny(text, "eE"); at >= 0 {
		e, err := strconv.Atoi(text[at+1:])
		if err != nil {
			return ""
		}
		exponent, text = e, text[:at]
	}
	whole, fraction, _ := strings.Cut(text, ".")
	exponent -= len(fraction)
	digits := strings.TrimLeft(whole+fraction, "0")
	trimmed := strings.TrimRight(digits, "0")
	if trimmed == "" {
		return sign + "0"
	}
	return sign + trimmed + "e" + strconv.Itoa(exponent+len(digits)-len(trimmed))
}
