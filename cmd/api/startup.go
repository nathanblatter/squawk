package main

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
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
// and the Google client secret. The three reads go to AWS at the same time:
// a cold start waits for the slowest of them, not for their sum.
//
// The outcome does not depend on which read finishes first. Every read is
// waited for, then judged in a fixed order: a signing key that cannot be
// read fails startup, then an admin hash that cannot be read; an unreadable
// Google secret is logged and leaves Sign in with Google off. A failed
// start returns nothing and logs nothing here.
func loadStartup(ctx context.Context, cfg config.Config, log *slog.Logger, kmsClient signer.KMSAPI, params paramAPI) (startup, error) {
	var (
		wg                      sync.WaitGroup
		ring                    *signer.Ring
		adminHash, googleSecret string
		ringErr, adminErr       error
		googleErr               error
	)
	wg.Go(func() { ring, ringErr = buildRing(ctx, cfg, kmsClient) })
	switch {
	case cfg.AdminToken != "":
		adminHash = secrets.Hash(cfg.AdminToken)
	case cfg.AdminTokenHashParam != "":
		wg.Go(func() { adminHash, adminErr = readParam(ctx, params, cfg.AdminTokenHashParam) })
	}
	if cfg.GoogleClientID != "" {
		googleSecret = cfg.GoogleClientSecret
		if cfg.GoogleClientSecretParam != "" {
			wg.Go(func() { googleSecret, googleErr = readParam(ctx, params, cfg.GoogleClientSecretParam) })
		}
	}
	wg.Wait()

	if ringErr != nil {
		return startup{}, ringErr
	}
	if adminErr != nil {
		return startup{}, adminErr
	}
	if googleErr != nil {
		// A missing secret must not take the whole API down; Google login stays off.
		log.Error("google client secret unavailable; Sign in with Google disabled", "err", googleErr)
		googleSecret = ""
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
