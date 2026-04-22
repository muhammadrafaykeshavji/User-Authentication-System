package main

import (
	"fmt"
	"log"
	"user-auth-service/config"
	"user-auth-service/database"
	"user-auth-service/handlers"
	"user-auth-service/repository"
	"user-auth-service/routes"

	"github.com/gin-gonic/gin"
)

func main() {
	// 1. Load configuration from environment variables (with local defaults)
	cfg := config.LoadConfig()
	log.Println("✅ Configuration loaded")

	// 2. Connect to the PostgreSQL database
	db, err := database.Connect(cfg)
	if err != nil {
		// Fatal exits the program — no point starting if we can't reach the DB
		log.Fatalf("❌ Failed to connect to database: %v", err)
	}
	defer db.Close() // ensure the connection pool is closed when main exits

	// 3. Initialise repositories (data-access layer)
	userRepo := repository.NewUserRepository(db)
	authRepo := repository.NewAuthRepository()

	// 4. Initialise handlers (HTTP layer) wired to their repositories
	authHandler := handlers.NewAuthHandler(userRepo, authRepo, cfg.JWTSecret)
	userHandler := handlers.NewUserHandler(userRepo)

	// 5. Create the Gin engine with the default logger and recovery middleware
	r := gin.Default()

	// 6. Register all routes (public + protected)
	routes.SetupRoutes(r, authHandler, userHandler, cfg.JWTSecret)

	// 7. Start the HTTP server
	addr := fmt.Sprintf(":%s", cfg.ServerPort)
	log.Printf("🚀 Server starting on http://localhost%s", addr)

	if err := r.Run(addr); err != nil {
		log.Fatalf("❌ Server failed to start: %v", err)
	}
}
