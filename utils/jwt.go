package utils

import (
	"errors"
	"time"
	"github.com/golang-jwt/jwt/v5"
)

// GenerateToken creates a signed JWT containing user_id and username claims.
// The token expires 24 hours from the time of generation, using HS256.
func GenerateToken(userID string, username string, secret string) (string, error) {
	// jwt.MapClaims is a map[string]interface{} that holds the token's payload
	claims := jwt.MapClaims{
		"user_id":  userID,
		"username": username,
		"exp":      time.Now().Add(24 * time.Hour).Unix(), // Unix timestamp for expiry
	}

	// Create a new token with the HS256 signing method and attach our claims
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	// Sign the token with the secret key — this produces the final encoded string
	tokenString, err := token.SignedString([]byte(secret))
	if err != nil {
		return "", err
	}

	return tokenString, nil
}

// ValidateToken parses and validates a JWT string using the provided secret.
// Returns the claims map if the token is valid, or an error otherwise.
func ValidateToken(tokenString string, secret string) (jwt.MapClaims, error) {
	// Parse the token; the key function is called to supply the signing key
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		// Ensure the signing method is HMAC — reject tokens signed with other algorithms
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(secret), nil
	})

	if err != nil {
		return nil, err
	}

	// Type-assert the parsed claims to jwt.MapClaims and check token validity
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token")
	}

	return claims, nil
}
