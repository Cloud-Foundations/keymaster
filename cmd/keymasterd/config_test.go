package main

import (
	"bufio"
	"crypto/mldsa"
	"io/ioutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cloud-Foundations/golib/pkg/log/testlogger"
)

// openssl genpkey  -algorithm ED25519 -out key.pem
const pkcs8Ed25519PrivateKey = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIHoHbl2RwHwmyWtXVLroUZEI+d/SqL3RKmECM5P7o7D5
-----END PRIVATE KEY-----`

func TestGenerateNewConfigInternal(t *testing.T) {
	t.Logf("hello")
	dir, err := ioutil.TempDir("", "config_testing")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir) // clean up
	configFilename := filepath.Join(dir, "config-test.yml")

	readerContent := dir + "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n"
	baseReader := strings.NewReader(readerContent)
	reader := bufio.NewReader(baseReader)
	passphrase := []byte("passphrase")
	err = generateNewConfigInternal(reader, configFilename, 2048, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	datapath := filepath.Join(dir, "var/lib/keymaster")
	err = os.MkdirAll(datapath, 0750)
	if err != nil {
		t.Fatal(err)
	}
	// AND not try to load
	_, err = loadVerifyConfigFile(configFilename, testlogger.New(t))
	if err != nil {
		t.Fatal(err)
	}

	// TODO: test decrypt file
}

func TestLoadSignersFromPemData(t *testing.T) {
	//testSignerPrivateKey
	state := RuntimeState{logger: testlogger.New(t)}
	state.Config.Base.ExperimentalFeaturesConf.AllowMLDSAPrimarySigner = true
	var err error
	//expect success just signer key
	successfulSigners := []string{testSignerPrivateKey, testMLDSA65PrivateKeySeedOnly}
	for _, signerPem := range successfulSigners {
		err := state.loadSignersFromPemData([]byte(signerPem), nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	err = state.loadSignersFromPemData([]byte(testSignerPrivateKey), []byte(pkcs8Ed25519PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	// now failure ... the signer is ed25519 which is not compatible with x509
	err = state.loadSignersFromPemData([]byte(pkcs8Ed25519PrivateKey), []byte(pkcs8Ed25519PrivateKey))
	if err == nil {
		t.Fatalf("Should have failed because signer is NOT a compatible key")
	}
	// another failure, both are RSA
	err = state.loadSignersFromPemData([]byte(testSignerPrivateKey), []byte(testSignerPrivateKey))
	if err == nil {
		t.Fatalf("Should have failed because passed edsigner is RSA not ed25519")
	}
	// another failure, signer is not even pem
	err = state.loadSignersFromPemData([]byte("hello"), []byte(testSignerPrivateKey))
	if err == nil {
		t.Fatalf("Should have failed because passed sginer data is not even pem")
	}
	err = state.loadSignersFromPemData([]byte(testSignerPrivateKey), []byte("hello"))
	if err == nil {
		t.Fatalf("Should have failed because signer ed signer is not even pem")
	}

}

func TesrParseExternalSigners(t *testing.T) {
	goodConfigs := []ExternalSignerConfig{
		ExternalSignerConfig{
			Type:     "yubipiv",
			Location: "yubipiv://MCowBQYDK2VwAyEABUlG-f3cM5LkFIox_M4qeNdBMYv1rD71Z0SnEXNP_bY=:123456@32720973",
		},
		ExternalSignerConfig{
			Type:     "yubipiv",
			Location: "yubipiv://MCowBQYDK2VwAyEABUlG-f3cM5LkFIox_M4qeNdBMYv1rD71Z0SnEXNP_bY=@32720973",
		},
		ExternalSignerConfig{
			Type:     "yubipiv",
			Location: "yubipiv://32720973",
		},
		ExternalSignerConfig{
			Type:     "AWS",
			Location: "arn:aws:kms:us-west-2:111111111111:key/1aadaaaa-cccc-bbbb-93af-155eb23a92d5",
		},
	}
	for _, extConfig := range goodConfigs {
		config, err := extConfig.Parse()
		if err != nil {
			t.Fatal(err)
		}
		if config.Type == ExternalSignerYubiPIV {
			if config.YKSerial != 32720973 {
				t.Fatal("serial does not match")
			}
		}
	}
	badConfigs := []ExternalSignerConfig{
		ExternalSignerConfig{
			Type:     "yubipiv",
			Location: "yubipiv://MCowBQYDK2VwAyEABUlG-f3cM5LkFIox_M4qeNdBMYv1rD71Z0SnEXNP_bY=:123456@example.com",
		},
		ExternalSignerConfig{
			Type:     "yubipiv",
			Location: "yubipiv://MCowBQYDK2VwAyEABUlG-f3cM5LkFIox_M4qeNdBMYv1rD71Z0SnEXNP_bY=xxxxxx@32720973",
		},
		ExternalSignerConfig{
			Type:     "AWS",
			Location: "arn://aws:kms:us-west-2:111111111111:key/1aadaaaa-cccc-bbbb-93af-155eb23a92d5",
		},
		ExternalSignerConfig{
			Type:     "AWS",
			Location: "arn:aws:non-kms:us-west-2:111111111111:key/1aadaaaa-cccc-bbbb-93af-155eb23a92d5",
		},
		ExternalSignerConfig{
			Type:     "AWS-FOO",
			Location: "arn://aws:kms:us-west-2:111111111111:key/1aadaaaa-cccc-bbbb-93af-155eb23a92d5",
		},
	}
	for _, extConfig := range badConfigs {
		_, err := extConfig.Parse()
		if err == nil {
			t.Fatalf("should have failed wtih config=%+v", extConfig)
		}
	}
}

// Mostly Written by claude (opus 5.5)
func TestValidatePrimarySigner(t *testing.T) {
	// Nil signer must always fail
	nilState := RuntimeState{logger: testlogger.New(t)}
	if err := nilState.validatePrimarySigner(); err == nil {
		t.Fatalf("nil signer should have failed validation")
	}

	testVectors := []struct {
		name        string
		privateKey  string
		allowMLDSA  bool
		expectValid bool
	}{
		{"rsa", testSignerPrivateKey, false, true},
		{"rsa-mldsa-allowed", testSignerPrivateKey, true, true},
		{"ecdsa-p384", pkcs8ecPrivateKey, false, true},
		{"ed25519", pkcs8Ed25519PrivateKey, false, true},
		{"mldsa65-not-allowed", testMLDSA65PrivateKeySeedOnly, false, false},
		{"mldsa65-allowed", testMLDSA65PrivateKeySeedOnly, true, true},
	}
	for _, tv := range testVectors {
		t.Run(tv.name, func(t *testing.T) {
			signer, err := getSignerFromPEMBytes([]byte(tv.privateKey))
			if err != nil {
				t.Fatalf("cannot parse private key: %s", err)
			}
			//state := RuntimeState{Signer: signer}
			state := RuntimeState{
				Signer: signer,
				logger: testlogger.New(t),
			}

			state.Config.Base.ExperimentalFeaturesConf.AllowMLDSAPrimarySigner = tv.allowMLDSA
			err = state.validatePrimarySigner()
			if tv.expectValid && err != nil {
				t.Fatalf("expected valid signer, got err=%s", err)
			}
			if !tv.expectValid && err == nil {
				t.Fatalf("expected validation failure, got success")
			}
		})
	}

	t.Run("mldsa44-rejected-even-when-allowed", func(t *testing.T) {
		key44, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatalf("cannot generate mldsa44 key: %s", err)
		}
		state := RuntimeState{
			Signer: key44,
			logger: testlogger.New(t),
		}
		state.Config.Base.ExperimentalFeaturesConf.AllowMLDSAPrimarySigner = true
		if err := state.validatePrimarySigner(); err == nil {
			t.Fatalf("expected ML-DSA-44 primary signer to be rejected")
		}
	})
}

func TestLoadSignersFromPemDataValidationFailureNoStateMutation(t *testing.T) {
	state := RuntimeState{logger: testlogger.New(t)}
	state.Config.Base.ExperimentalFeaturesConf.AllowMLDSAPrimarySigner = false
	err := state.loadSignersFromPemData([]byte(testMLDSA65PrivateKeySeedOnly), []byte(pkcs8Ed25519PrivateKey))
	if err == nil {
		t.Fatalf("expected disallowed ML-DSA signer to fail loadSignersFromPemData")
	}
	if state.Signer != nil {
		t.Fatalf("expected state.Signer to remain nil on validation failure")
	}
	if state.Ed25519Signer != nil {
		t.Fatalf("expected state.Ed25519Signer to remain nil on validation failure")
	}
	if len(state.caCertDer) != 0 {
		t.Fatalf("expected state.caCertDer to remain empty on validation failure, got %d", len(state.caCertDer))
	}
}
