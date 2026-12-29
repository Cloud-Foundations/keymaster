package main

import (
	"crypto"
	"crypto/mldsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Cloud-Foundations/golib/pkg/log/testlogger"
)

func TestPublicSSHCASkipsMLDSA(t *testing.T) {
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := getSignerFromPEMBytes([]byte(pkcs8Ed25519PrivateKey))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("mixed-mldsa-and-ed25519", func(t *testing.T) {
		state := RuntimeState{
			Signer:              mldsaKey,
			KeymasterPublicKeys: []crypto.PublicKey{mldsaKey.Public(), edSigner.Public()},
			logger:              testlogger.New(t),
		}
		req := httptest.NewRequest(http.MethodGet, publicPath+"sshca", nil)
		rec := httptest.NewRecorder()
		state.publicPathHandler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d (body=%q)", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "ssh-mldsa-") {
			t.Fatalf("expected standalone ML-DSA key to be skipped, got %q", rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "ssh-ed25519 ") {
			t.Fatalf("expected ssh-ed25519 key in response, got %q", rec.Body.String())
		}
	})

	t.Run("mldsa-only-returns-404", func(t *testing.T) {
		state := RuntimeState{
			Signer:              mldsaKey,
			KeymasterPublicKeys: []crypto.PublicKey{mldsaKey.Public()},
			logger:              testlogger.New(t),
		}
		req := httptest.NewRequest(http.MethodGet, publicPath+"sshca", nil)
		rec := httptest.NewRecorder()
		state.publicPathHandler(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected status 404, got %d (body=%q)", rec.Code, rec.Body.String())
		}
	})
}
