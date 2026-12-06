package prefixleasetest_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/djylb/prefixlease"
	"github.com/djylb/prefixlease/prefixleasetest"
)

// Every vector decodes as the file says, and valid bodies encode back.
func TestVectorsDecode(t *testing.T) {
	t.Parallel()
	vs := prefixleasetest.Vectors()
	if len(vs) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range vs {
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			checkVector(t, v)
		})
	}
	if _, ok := prefixleasetest.Lookup("withdraw_limited_count_bytes"); !ok {
		t.Fatal("Lookup")
	}
}

func checkVector(t *testing.T, v prefixleasetest.Vector) {
	t.Helper()
	s, err := prefixlease.Decode(v.SetName, v.Body, v.Received)
	if v.Field != "" {
		var fe prefixlease.FieldError
		if !errors.As(err, &fe) || fe.Field != v.Field {
			t.Fatalf("Decode = %+v, %v; want invalid %s", s, err, v.Field)
		}
		return
	}
	if err != nil || !s.Equal(v.Snapshot) {
		t.Fatalf("Decode = %+v, %v; want %+v", s, err, v.Snapshot)
	}
	again, err := prefixlease.Encode(v.Snapshot, v.Received)
	if err != nil || !bytes.Equal(again, v.Body) {
		t.Fatalf("Encode = %x, %v; want %x", again, err, v.Body)
	}
}
