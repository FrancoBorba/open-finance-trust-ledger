package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/go-jose/go-jose/v4"
)

// FileRegistry holds the clients read from a JSON file. It never changes after
// loading, so concurrent requests can read it without a lock.
type FileRegistry struct {
	clients map[string]Client // indexed by client_id
}

// registryFile mirrors the JSON file. client_id and jwks are the names used by
// dynamic client registration (RFC 7591).
type registryFile struct {
	Clients []struct {
		ClientID string             `json:"client_id"`
		JWKS     jose.JSONWebKeySet `json:"jwks"`
	} `json:"clients"`
}

// LoadFileRegistry reads the registered clients from path. One bad entry fails
// the whole load: better to stop at startup than to refuse a client later.
func LoadFileRegistry(path string) (*FileRegistry, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read clients file: %w", err)
	}

	var file registryFile
	if err := json.Unmarshal(content, &file); err != nil {
		return nil, fmt.Errorf("failed to parse clients file %s: %w", path, err)
	}

	clients := make(map[string]Client, len(file.Clients))
	for _, entry := range file.Clients {
		client, err := newClient(entry.ClientID, entry.JWKS)
		if err != nil {
			return nil, fmt.Errorf("client %q: %w", entry.ClientID, err)
		}
		if _, repeated := clients[client.ID]; repeated {
			return nil, fmt.Errorf("client %q: repeated client_id", client.ID)
		}
		clients[client.ID] = client
	}

	return &FileRegistry{clients: clients}, nil
}

// FindClient returns the client registered with clientID, or ErrUnknownClient.
// The context is unused here; a database or a jwks_uri would need it.
func (r *FileRegistry) FindClient(_ context.Context, clientID string) (Client, error) {
	client, ok := r.clients[clientID]
	if !ok {
		return Client{}, ErrUnknownClient
	}
	return client, nil
}
