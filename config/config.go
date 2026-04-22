package config

import (
	"log"
	"os"

	"github.com/joho/godotenv"
)

// Config holds all application configuration values loaded from environment variables.
type Config struct {
	DBHost     string
	DBPort     string
	DBUser     string
	DBPassword string
	DBName     string
	JWTSecret  string
	ServerPort string
}

// getEnv reads an environment variable and falls back to a default value
// if the variable is not set. This makes local development easy without
// requiring a .env file.
func getEnv(key, defaultValue string) string {
	if value, exists := os.LookupEnv(key); exists {
		return value
	}
	return defaultValue
}

// LoadConfig reads environment variables and returns a populated Config struct.
// Hardcoded defaults are suitable for a local PostgreSQL installation.
func LoadConfig() Config {
	// Load values from .env into the system
	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found or error loading it, proceeding with default environment variables")
	}
	return Config{
		DBHost:     getEnv("DB_HOST", "localhost"),
		DBPort:     getEnv("DB_PORT", "5432"),
		DBUser:     getEnv("DB_USER", "postgres"),
		DBPassword: getEnv("DB_PASSWORD", "1234"),
		DBName:     getEnv("DB_NAME", "User Authentication System"),
		JWTSecret:  getEnv("JWT_SECRET", "super-secret-jwt-key-change-in-production"),
		ServerPort: getEnv("SERVER_PORT", "8080"),
	}
}
