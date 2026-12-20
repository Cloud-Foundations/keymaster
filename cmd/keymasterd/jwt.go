package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v5"
	"github.com/go-jose/go-jose/v5/cryptosigner"
	"github.com/go-jose/go-jose/v5/jwt"
	"golang.org/x/crypto/ssh"
	"golang.org/x/exp/maps"
)

func publicToPreferedJoseSigAlgo(pubkey crypto.PublicKey) (jose.SignatureAlgorithm, error) {
	switch key := pubkey.(type) {
	case ed25519.PublicKey:
		return jose.EdDSA, nil
	case *ecdsa.PublicKey:
		switch key.Curve {
		case elliptic.P256():
			return jose.ES256, nil
		case elliptic.P384():
			return jose.ES384, nil
		case elliptic.P521():
			return jose.ES512, nil
		default:
			return jose.HS256, fmt.Errorf("invalid pub key")
		}
	case *rsa.PublicKey:
		return jose.RS256, nil
	case *mldsa.PublicKey:
		keySize := key.Parameters().PublicKeySize()
		switch keySize {
		case mldsa.MLDSA44PublicKeySize:
			return jose.MLDSA44, nil
		case mldsa.MLDSA65PublicKeySize:
			return jose.MLDSA65, nil
		case mldsa.MLDSA87PublicKeySize:
			return jose.MLDSA87, nil
		default:
			return jose.HS256, fmt.Errorf("invalid mldsa public key")
		}

	default:
		return jose.HS256, fmt.Errorf("invalid pub key")
	}
}

// TODO: optimize to call this just once, once all keys are known
func (state *RuntimeState) getJoseKeymastedVerifierList() ([]jose.SignatureAlgorithm, error) {
	algorithmSet := make(map[jose.SignatureAlgorithm]struct{})
	state.logger.Debugf(3, "pubkeys=%+v", state.KeymasterPublicKeys)
	for _, pubKey := range state.KeymasterPublicKeys {
		keyAlg, err := publicToPreferedJoseSigAlgo(pubKey)
		if err != nil {
			return nil, err
		}
		algorithmSet[keyAlg] = struct{}{}

	}
	state.logger.Debugf(4, "jwt verifier algorithms = %+v", algorithmSet)
	return maps.Keys(algorithmSet), nil
}

// This actually gets the SSH key fingerprint...
// TODO: for mldsa since there is not ssh fingerprint we compute the sha256 of the
// public key bytes. Maybe do this isntead for everyone?
func getKeyFingerprint(pubkey crypto.PublicKey) (string, error) {
	h := sha256.New()
	switch key := pubkey.(type) {
	case *mldsa.PublicKey:
		pubBytes := key.Bytes()
		h.Write(pubBytes)
	default:
		sshPublicKey, err := ssh.NewPublicKey(key)
		if err != nil {
			return "", err
		}
		h.Write(sshPublicKey.Marshal())
	}
	fp := fmt.Sprintf("%x", h.Sum(nil))
	return fp, nil

}

func (state *RuntimeState) idpGetIssuer() string {
	issuer := "https://" + state.HostIdentity
	if state.Config.Base.HttpAddress != ":443" {
		issuer = issuer + state.Config.Base.HttpAddress
	}
	return issuer
}

func (state *RuntimeState) JWTClaims(t *jwt.JSONWebToken, dest ...interface{}) (err error) {
	for _, key := range state.KeymasterPublicKeys {
		err = t.Claims(key, dest...)
		if err == nil {
			return nil
		}
	}
	if err != nil {
		return err
	}
	err = errors.New("No valid key found")
	return err
}

func getJoseSignerFromSigner(signer crypto.Signer) (jose.Signer, error) {
	signerOptions := (&jose.SignerOptions{}).WithType("JWT")
	sigAlgo, err := publicToPreferedJoseSigAlgo(signer.Public())
	if err != nil {
		return nil, fmt.Errorf("cannot find preferred lgo err=%s", err)
	}

	internalSigner := cryptosigner.Opaque(signer)
	return jose.NewSigner(jose.SigningKey{Algorithm: sigAlgo, Key: internalSigner}, signerOptions)
}

func (state *RuntimeState) genNewSerializedAuthJWT(username string,
	authLevel int, durationSeconds int64) (string, error) {
	return state.genNewSerializedAuthJWTWithCertNotAfter(username, authLevel, durationSeconds,
		time.Now().Add(maxCertificateLifetime))
}

func (state *RuntimeState) genNewSerializedAuthJWTWithCertNotAfter(username string,
	authLevel int, durationSeconds int64, certNotAfter time.Time) (string, error) {
	signer, err := getJoseSignerFromSigner(state.Signer)
	if err != nil {
		return "", fmt.Errorf("cannot create new jose signer err=%s", err)
	}
	if durationSeconds < 0 {
		return "", fmt.Errorf("Duration Must be non-negative")
	}
	issuer := state.idpGetIssuer()
	authToken := authInfoJWT{Issuer: issuer, Subject: username,
		Audience: []string{issuer}, AuthType: authLevel, TokenType: "keymaster_auth"}
	authToken.NotBefore = time.Now().Unix()
	authToken.IssuedAt = authToken.NotBefore
	authToken.Expiration = authToken.NotBefore + durationSeconds
	authToken.CertNotAfter = certNotAfter.Unix()

	return jwt.Signed(signer).Claims(authToken).Serialize()
}

func (state *RuntimeState) getAuthInfoFromAuthJWT(serializedToken string) (
	rvalue authInfo, err error) {
	return state.getAuthInfoFromJWT(serializedToken, "keymaster_auth")
}

func (state *RuntimeState) getAuthInfoFromJWT(serializedToken,
	tokenType string) (rvalue authInfo, err error) {
	sigAlgos, err := state.getJoseKeymastedVerifierList()
	if err != nil {
		return rvalue, err
	}
	tok, err := jwt.ParseSigned(serializedToken, sigAlgos)
	if err != nil {
		return rvalue, err
	}
	inboundJWT := authInfoJWT{}
	if err := state.JWTClaims(tok, &inboundJWT); err != nil {
		logger.Printf("err=%s", err)
		return rvalue, err
	}
	//At this stage is now crypto verified, now is time to verify sane values
	issuer := state.idpGetIssuer()
	if inboundJWT.Issuer != issuer || inboundJWT.TokenType != tokenType ||
		len(inboundJWT.Audience) < 1 || inboundJWT.Audience[0] != issuer ||
		inboundJWT.NotBefore > time.Now().Unix() {
		err = errors.New("invalid JWT values")
		return rvalue, err
	}
	state.logger.Debugf(3, "inbound jwtinfo=%+v", inboundJWT)
	rvalue.AuthType = inboundJWT.AuthType
	rvalue.ExpiresAt = time.Unix(inboundJWT.Expiration, 0)
	rvalue.CertNotAfter = time.Unix(inboundJWT.CertNotAfter, 0)
	if inboundJWT.CertNotAfter < inboundJWT.NotBefore { //backwards compat
		rvalue.CertNotAfter = time.Unix(inboundJWT.NotBefore, 0).Add(maxCertificateLifetime)
	}
	rvalue.Username = inboundJWT.Subject
	return rvalue, nil
}

func (state *RuntimeState) updateAuthJWTWithNewAuthLevel(intoken string, newAuthLevel int) (string, error) {
	signer, err := getJoseSignerFromSigner(state.Signer)
	if err != nil {
		return "", err
	}
	incomingAlgos, err := state.getJoseKeymastedVerifierList()
	if err != nil {
		return "", err
	}

	tok, err := jwt.ParseSigned(intoken, incomingAlgos)
	if err != nil {
		return "", err
	}
	parsedJWT := authInfoJWT{}
	if err := state.JWTClaims(tok, &parsedJWT); err != nil {
		logger.Printf("err=%s", err)
		return "", err
	}
	issuer := state.idpGetIssuer()
	if parsedJWT.Issuer != issuer || parsedJWT.TokenType != "keymaster_auth" ||
		len(parsedJWT.Audience) < 1 || parsedJWT.Audience[0] != issuer ||
		parsedJWT.NotBefore > time.Now().Unix() {
		err = errors.New("invalid JWT values")
		return "", err
	}
	parsedJWT.AuthType = newAuthLevel
	return jwt.Signed(signer).Claims(parsedJWT).Serialize()
}

func (state *RuntimeState) genNewSerializedStorageStringDataJWT(username string, dataType int, data string, expiration int64) (string, error) {
	signer, err := getJoseSignerFromSigner(state.Signer)
	if err != nil {
		return "", err
	}
	issuer := state.idpGetIssuer()
	storageToken := storageStringDataJWT{Issuer: issuer, Subject: username,
		Audience: []string{issuer}, DataType: dataType,
		TokenType: "storage_data", Data: data}
	storageToken.NotBefore = time.Now().Unix()
	storageToken.IssuedAt = storageToken.NotBefore
	storageToken.Expiration = expiration

	return jwt.Signed(signer).Claims(storageToken).Serialize()
}

func (state *RuntimeState) getStorageDataFromStorageStringDataJWT(serializedToken string) (rvalue storageStringDataJWT, err error) {
	incomingAlgos, err := state.getJoseKeymastedVerifierList()
	if err != nil {
		return rvalue, err
	}
	tok, err := jwt.ParseSigned(serializedToken, incomingAlgos)
	if err != nil {
		return rvalue, err
	}
	inboundJWT := storageStringDataJWT{}
	if err := state.JWTClaims(tok, &inboundJWT); err != nil {
		logger.Printf("err=%s", err)
		return rvalue, err
	}
	// At this stage crypto has been verified (data actually comes from a valid signer),
	// Now is time to do semantic validation
	issuer := state.idpGetIssuer()
	if inboundJWT.Issuer != issuer || inboundJWT.TokenType != "storage_data" ||
		len(inboundJWT.Audience) < 1 || inboundJWT.Audience[0] != issuer ||
		inboundJWT.NotBefore > time.Now().Unix() {
		err = errors.New("invalid JWT values")
		return rvalue, err
	}
	return inboundJWT, nil
}
