package database

import (
	"database/sql"
	"fmt"
	"log"
	"user-auth-service/config"

	_ "github.com/lib/pq" // pq registers itself as the "postgres" driver with database/sql
)

/*
Run the following SQL in pgAdmin BEFORE starting the server:

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    username VARCHAR(100) UNIQUE NOT NULL,
    date_of_birth VARCHAR(20) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    gender VARCHAR(20) NOT NULL,
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_sessions (
    id SERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT NOW(),
    expires_at TIMESTAMP NOT NULL,
    deleted_at TIMESTAMP DEFAULT NULL   -- NULL = active; set to NOW() on logout
);
*/

// Connect opens a connection to PostgreSQL using the provided config
// and verifies the connection with a Ping. Returns the *sql.DB instance.
func Connect(cfg config.Config) (*sql.DB, error) {
	// Build the DSN (Data Source Name) connection string for lib/pq
	dsn := fmt.Sprintf(
		"host=%s port=%s user=%s password='%s' dbname='%s' sslmode=disable",
		cfg.DBHost,
		cfg.DBPort,
		cfg.DBUser,
		cfg.DBPassword,
		cfg.DBName,
	)

	// sql.Open does NOT actually connect — it just validates the arguments
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Ping actually establishes the connection and confirms the DB is reachable
	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	log.Println("✅ Successfully connected to PostgreSQL database")
	return db, nil
}
