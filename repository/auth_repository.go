package repository

import (
	"golang.org/x/crypto/bcrypt"
)

// AuthRepository handles all password-related cryptographic operations.
type AuthRepository struct{}

// NewAuthRepository creates and returns a new AuthRepository instance.
func NewAuthRepository() *AuthRepository {
	return &AuthRepository{}
}

// HashPassword takes a plain-text password and returns its bcrypt hash.
// Cost of 14 provides strong security (higher cost = slower, more secure).
func (r *AuthRepository) HashPassword(password string) (string, error) {
	// bcrypt.GenerateFromPassword returns a salted hash; the salt is embedded in the hash
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), 14)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

// CheckPasswordHash compares a plain-text password against a stored bcrypt hash.
// Returns true if they match, false otherwise. bcrypt handles the salt automatically.
func (r *AuthRepository) CheckPasswordHash(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil // nil error means the password matches the hash
}
