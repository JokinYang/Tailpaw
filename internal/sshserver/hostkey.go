package sshserver

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

// LoadOrGenerateHostKey returns the ed25519 host key stored at path,
// creating it when the file does not exist. An empty path gives a key that
// lives only as long as the process, which is enough for tests.
//
// The file holds the key in PKCS#8 form and is readable by its owner only.
// Clients pin the public half, so it must survive restarts and upgrades.
//
// Adapted from tailcat's tailcat_ssh.go.
// Copyright (c) Tailscale Inc & contributors, BSD-3-Clause.
func LoadOrGenerateHostKey(path string) (ssh.Signer, error) {
	if path == "" {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("host key: %w", err)
		}
		return ssh.NewSignerFromKey(priv)
	}
	block, err := readOrCreateKey(path)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(pem.EncodeToMemory(block))
	if err != nil {
		return nil, fmt.Errorf("host key: parsing %s: %w", path, err)
	}
	return signer, nil
}

// HostKeyFingerprint returns the fingerprint to show next to a pairing
// string, in the form ssh-keygen prints.
func HostKeyFingerprint(key ssh.PublicKey) string {
	return ssh.FingerprintSHA256(key)
}

func readOrCreateKey(path string) (*pem.Block, error) {
	if data, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("host key: %s holds no PEM block", path)
		}
		return block, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("host key: reading %s: %w", path, err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("host key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("host key: %w", err)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("host key: %w", err)
		}
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, fmt.Errorf("host key: writing %s: %w", path, err)
	}
	return block, nil
}
