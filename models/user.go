package models

import "time"

// User represents the full user record as stored in the database.
type User struct {
	ID           string    `json:"id"`
	FirstName    string    `json:"first_name"`
	LastName     string    `json:"last_name"`
	Username     string    `json:"username"`
	DateOfBirth  string    `json:"date_of_birth"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"password_hash,omitempty"` // omitempty prevents exposure in public responses
	Gender       string    `json:"gender"`
	CreatedAt    time.Time `json:"created_at"`
}

// SignUpRequest is the request body for the /signup endpoint.
// It uses a plain Password field instead of PasswordHash — hashing is done in the handler.
type SignUpRequest struct {
	FirstName   string `json:"first_name"`
	LastName    string `json:"last_name"`
	Username    string `json:"username"`
	DateOfBirth string `json:"date_of_birth"`
	Email       string `json:"email"`
	Password    string `json:"password"`
	Gender      string `json:"gender"`
}

// LoginRequest is the request body for the /login endpoint.
// Identifier can be either a username or an email address.
type LoginRequest struct {
	Identifier string `json:"identifier"` // username or email
	Password   string `json:"password"`
}
