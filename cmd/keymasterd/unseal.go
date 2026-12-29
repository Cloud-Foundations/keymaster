package main

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Cloud-Foundations/golib/pkg/awsutil/metadata"
	"github.com/Cloud-Foundations/golib/pkg/awsutil/secretsmgr"
	"github.com/Cloud-Foundations/keymaster/lib/cryptoutils"
	"github.com/aws/aws-sdk-go/aws/ec2metadata"
)

func (config *autoUnseal) applyDefaults() {
	if config.AwsSecretKey == "" {
		config.AwsSecretKey = "UnsealPassword"
	}
}

func (state *RuntimeState) readyzHandler(w http.ResponseWriter,
	r *http.Request) {
	if state.Signer == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintf(w, "not ready\n")
	} else {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "OK\n")
	}
}

func (state *RuntimeState) secretInjectorHandler(w http.ResponseWriter,
	r *http.Request) {
	// checks this is only allowed when using TLS client certs.. all other authn
	// mechanisms are considered invalid... for now no authz mechanisms are in
	// place i.e. Any user with a valid cert can use this handler
	if r.TLS == nil {
		state.writeFailureResponse(w, r, http.StatusInternalServerError, "")
		logger.Printf("We require TLS\n")
		return
	}
	if len(r.TLS.VerifiedChains) < 1 {
		state.writeFailureResponse(w, r, http.StatusForbidden, "")
		logger.Printf("Forbidden\n")
		return
	}
	clientName := r.TLS.VerifiedChains[0][0].Subject.CommonName
	logger.Printf("Got connection from %s", clientName)
	r.ParseForm()
	sshCAPassword, ok := r.Form["ssh_ca_password"]
	if !ok {
		state.writeFailureResponse(w, r, http.StatusBadRequest,
			"Invalid Post, missing data")
		logger.Printf("missing ssh_ca_password")
		return
	}
	if err := state.unsealCA([]byte(sshCAPassword[0]), clientName); err != nil {
		state.writeFailureResponse(w, r, http.StatusBadRequest,
			"Invalid Post, "+err.Error())
		logger.Println(err)
		return
	}
	w.WriteHeader(200)
	fmt.Fprintf(w, "OK\n")
	//fmt.Fprintf(w, "%+v\n", r.TLS)
}

func (state *RuntimeState) beginAutoUnseal() {
	go state.autoUnsealAwsLoop()
}

func (state *RuntimeState) autoUnsealAwsLoop() {
	if state.Config.Base.AutoUnseal.AwsSecretId == "" {
		return
	}
	metadataClient, err := metadata.GetMetadataClient()
	if err != nil {
		state.logger.Println(err)
		return
	}
	for {
		if state.isUnsealed() {
			return
		}
		if err := state.tryAwsUnseal(metadataClient); err != nil {
			state.logger.Printf(
				"error unsealing with AWS Secrets Manager: %s\n", err)
			state.logger.Println("will try again")
			time.Sleep(time.Minute * 5)
		} else {
			return
		}
	}
}

func (state *RuntimeState) isUnsealed() bool {
	state.Mutex.Lock()
	defer state.Mutex.Unlock()
	return state.Signer != nil
}

func (state *RuntimeState) tryAwsUnseal(
	metadataClient *ec2metadata.EC2Metadata) error {
	config := state.Config.Base.AutoUnseal
	secrets, err := secretsmgr.GetAwsSecret(metadataClient, config.AwsSecretId,
		state.logger)
	if err != nil {
		return err
	}
	password, ok := secrets[config.AwsSecretKey]
	if !ok {
		return fmt.Errorf("key: %s not found in secret", config.AwsSecretKey)
	}
	return state.unsealCA([]byte(password), "AWS Secrets Manager")
}

func (state *RuntimeState) unsealCA(password []byte, clientName string) error {
	state.Mutex.Lock()
	defer state.Mutex.Unlock()
	// TODO.. move network error blocks to goroutines
	if state.Signer != nil {
		return errors.New("signer not null, already unlocked")
	}
	signerPlaintextBytes, err := cryptoutils.PGPDecryptArmoredBytes(state.SSHCARawFileContent, password)
	if err != nil {
		return err
	}
	var ed25519PlaintextBytes []byte
	if state.Ed25519CAFileContent != nil && len(state.Ed25519CAFileContent) > 0 {
		ed25519PlaintextBytes, err = cryptoutils.PGPDecryptArmoredBytes(state.Ed25519CAFileContent, password)
		if err != nil {
			state.logger.Printf("failed to decrypt Ed25519 key file")
			return err
		}
	}

	sendMessage := false
	if state.Signer == nil {
		sendMessage = true
	}
	err = state.loadSignersFromPemData(signerPlaintextBytes, ed25519PlaintextBytes)
	if err != nil {
		return err
	}
	err = state.validatePrimarySigner()
	if err != nil {
		return err
	}
	state.signerPublicKeyToKeymasterKeys()
	if sendMessage {
		state.SignerIsReady <- true
	}
	// TODO... make success a goroutine
	return nil
}
