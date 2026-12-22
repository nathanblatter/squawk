package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"

	"github.com/nathanblatter/squawk/internal/config"
	"github.com/nathanblatter/squawk/internal/secrets"
	"github.com/nathanblatter/squawk/internal/signer"
)

// paramAPI is the slice of the SSM client startup uses.
type paramAPI interface {
	GetParameter(ctx context.Context, in *ssm.GetParameterInput, opts ...func(*ssm.Options)) (*ssm.GetParameterOutput, error)
}

// startup is what the process must fetch before it can serve.
type startup struct {
	// ring holds the signing keys, in configured order.
	ring *signer.Ring
	// adminHash is the stored hash of the interim admin token; empty turns
	// the bearer off.
	adminHash string
	// googleSecret is empty when Sign in with Google is off.
	googleSecret string
}

// loadStartup fetches the signing keys' public halves, the admin token hash
// and the Google client secret. A signing key or admin hash that cannot be
// read fails startup, the signing key's error first; an unreadable Google
// secret is logged and leaves Sign in with Google off.
func loadStartup(ctx context.Context, cfg config.Config, log *slog.Logger, kmsClient signer.KMSAPI, params paramAPI) (startup, error) {
	ring, err := buildRing(ctx, cfg, kmsClient)
	if err != nil {
		return startup{}, err
	}
	adminHash := ""
	switch {
	case cfg.AdminToken != "":
		adminHash = secrets.Hash(cfg.AdminToken)
	case cfg.AdminTokenHashParam != "":
		if adminHash, err = readParam(ctx, params, cfg.AdminTokenHashParam); err != nil {
			return startup{}, err
		}
	}
	googleSecret := ""
	if cfg.GoogleClientID != "" {
		googleSecret = cfg.GoogleClientSecret
		if cfg.GoogleClientSecretParam != "" {
			if googleSecret, err = readParam(ctx, params, cfg.GoogleClientSecretParam); err != nil {
				// A missing secret must not take the whole API down; Google login stays off.
				log.Error("google client secret unavailable; Sign in with Google disabled", "err", err)
				googleSecret = ""
			}
		}
	}
	return startup{ring: ring, adminHash: adminHash, googleSecret: googleSecret}, nil
}

// readParam reads one SSM parameter, decrypted.
func readParam(ctx context.Context, params paramAPI, name string) (string, error) {
	out, err := params.GetParameter(ctx, &ssm.GetParameterInput{Name: aws.String(name), WithDecryption: aws.Bool(true)})
	if err != nil {
		return "", fmt.Errorf("read ssm %s: %w", name, err)
	}
	return aws.ToString(out.Parameter.Value), nil
}

func buildRing(ctx context.Context, cfg config.Config, kmsClient signer.KMSAPI) (*signer.Ring, error) {
	if cfg.LocalSigner {
		s, err := signer.NewLocal("local-" + time.Now().UTC().Format("20060102T150405"))
		if err != nil {
			return nil, err
		}
		return signer.NewRing(s)
	}
	signers := make([]signer.Signer, 0, len(cfg.SigningKeyIDs))
	for _, id := range cfg.SigningKeyIDs {
		s, err := signer.NewKMS(ctx, kmsClient, id)
		if err != nil {
			return nil, err
		}
		signers = append(signers, s)
	}
	return signer.NewRing(signers...)
}
