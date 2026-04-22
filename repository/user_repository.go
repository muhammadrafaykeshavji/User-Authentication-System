package repository

import (
	"database/sql"
	"time"
	"user-auth-service/models"
)

// UserRepository wraps the database connection and exposes user-related DB operations.
type UserRepository struct {
	DB *sql.DB
}

// NewUserRepository creates and returns a new UserRepository instance.
func NewUserRepository(db *sql.DB) *UserRepository {
	return &UserRepository{DB: db}
}

// CreateUser inserts a new user record into the users table.
// All fields from the models.User struct are mapped to the corresponding columns.
func (r *UserRepository) CreateUser(user models.User) error {
	query := `
		INSERT INTO users (id, first_name, last_name, username, date_of_birth, email, password_hash, gender, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`
	_, err := r.DB.Exec(query,
		user.ID,
		user.FirstName,
		user.LastName,
		user.Username,
		user.DateOfBirth,
		user.Email,
		user.PasswordHash,
		user.Gender,
		user.CreatedAt,
	)
	return err
}

// GetAllUsers retrieves all user records, intentionally excluding the password_hash
// column for security — this list is meant for public/admin consumption.
func (r *UserRepository) GetAllUsers() ([]models.User, error) {
	query := `
		SELECT id, first_name, last_name, username, date_of_birth, email, gender, created_at
		FROM users
		ORDER BY created_at DESC
	`
	rows, err := r.DB.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close() // always close rows to avoid connection leaks

	var users []models.User
	for rows.Next() {
		var u models.User
		err := rows.Scan(
			&u.ID,
			&u.FirstName,
			&u.LastName,
			&u.Username,
			&u.DateOfBirth,
			&u.Email,
			&u.Gender,
			&u.CreatedAt,
		)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}

	// Check for errors encountered during iteration
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return users, nil
}

// GetUserByUsernameOrEmail finds a single user by matching either the username
// or email column. This supports flexible login with either identifier.
// Password hash IS included here because it's needed for authentication checks.
func (r *UserRepository) GetUserByUsernameOrEmail(identifier string) (*models.User, error) {
	query := `
		SELECT id, first_name, last_name, username, date_of_birth, email, password_hash, gender, created_at
		FROM users
		WHERE username = $1 OR email = $1
		LIMIT 1
	`
	var u models.User
	err := r.DB.QueryRow(query, identifier).Scan(
		&u.ID,
		&u.FirstName,
		&u.LastName,
		&u.Username,
		&u.DateOfBirth,
		&u.Email,
		&u.PasswordHash,
		&u.Gender,
		&u.CreatedAt,
	)
	if err != nil {
		return nil, err // returns sql.ErrNoRows if not found, caller should check
	}

	return &u, nil

	// GetUserByID fetches a single user by their unique ID.
	// Excludes password_hash for security.

}

func (r *UserRepository) GetUserByID(id string) (*models.User, error) {
	query := `
		SELECT id, first_name, last_name, username, date_of_birth, email, gender, created_at
		FROM users
		WHERE id = $1
		LIMIT 1
	`
	var u models.User
	err := r.DB.QueryRow(query, id).Scan(
		&u.ID,
		&u.FirstName,
		&u.LastName,
		&u.Username,
		&u.DateOfBirth,
		&u.Email,
		&u.Gender,
		&u.CreatedAt,
	)
	if err != nil {
		return nil, err
	}

	return &u, nil
}

func (r *UserRepository) SaveSession(userID string, token string, expiresAt time.Time) error {

	query := `
		INSERT INTO user_sessions (user_id, token, expires_at)
		VALUES ($1, $2, $3)
	`
	_, err := r.DB.Exec(query, userID, token, expiresAt)
	return err

}

func (r *UserRepository) ValidateSession(token string) (bool, error) {
    var exists bool
    query := `SELECT EXISTS(SELECT 1 FROM user_sessions WHERE token = $1 AND deleted_at IS NULL AND expires_at > NOW())`
    err := r.DB.QueryRow(query, token).Scan(&exists)
    return exists, err
}


func (r *UserRepository) DeleteAllSessions(userID string) error {
    query := `UPDATE user_sessions SET deleted_at = NOW() WHERE user_id = $1 AND deleted_at IS NULL`
    _, err := r.DB.Exec(query, userID)
    return err
}

