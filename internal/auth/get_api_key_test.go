package auth

import (
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name        string
		headers     http.Header
		wantKey     string
		wantErr     bool
		errContains string
	}{
		{
			name: "valid ApiKey header",
			headers: http.Header{
				"Authorization": []string{"ApiKey secret-key-123"},
			},
			wantKey: "secret-key-123",
			wantErr: false,
		},
		{
			name:    "missing Authorization header",
			headers: http.Header{},
			wantErr: true,
		},
		{
			name: "empty Authorization header",
			headers: http.Header{
				"Authorization": []string{""},
			},
			wantErr: true,
		},
		{
			name: "malformed header without space",
			headers: http.Header{
				"Authorization": []string{"ApiKeysecret-key-123"},
			},
			wantErr: true,
		},
		{
			name: "wrong auth scheme (Bearer instead of ApiKey)",
			headers: http.Header{
				"Authorization": []string{"Bearer secret-key-123"},
			},
			wantErr: true,
		},
		{
			name: "ApiKey scheme with missing token (matches starter splitAuth behavior)",
			headers: http.Header{
				"Authorization": []string{"ApiKey "},
			},
			wantKey: "",
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotKey, err := GetAPIKey(tc.headers)

			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got nil (key=%q)", gotKey)
				}
				if tc.errContains != "" && err.Error() != tc.errContains {
					t.Fatalf("unexpected error: got %q, want %q", err.Error(), tc.errContains)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotKey != tc.wantKey {
				t.Fatalf("got key %q, want %q", gotKey, tc.wantKey)
			}
		})
	}
}
