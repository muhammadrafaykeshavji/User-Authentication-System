package routes

import (
	"user-auth-service/handlers"
	"user-auth-service/middleware"

	"github.com/gin-gonic/gin"
)

// SetupRoutes registers all application routes on the provided Gin engine.
// Public routes are accessible without a token; protected routes require a valid JWT.
func SetupRoutes(
	r *gin.Engine,
	authHandler *handlers.AuthHandler,
	userHandler *handlers.UserHandler,
	jwtSecret string,
) {
	// ── Frontend routes ───────────────────────────────────────────────────────
	r.StaticFile("/login", "./frontend/login.html")
	r.StaticFile("/signup", "./frontend/signup.html")
	r.StaticFile("/dashboard", "./frontend/dashboard.html")

	// ── Public routes ─────────────────────────────────────────────────────────
	// No authentication required for these endpoints
	authGroup := r.Group("/api/v1/auth")
	{
		authGroup.POST("/signup", authHandler.SignUp)
		authGroup.POST("/login", authHandler.Login)
		
	}

	// ── Protected routes ──────────────────────────────────────────────────────
	// Every request to this group must include a valid "Authorization: Bearer <token>" header
	protectedGroup := r.Group("/api/v1")
	protectedGroup.Use(middleware.AuthMiddleware(jwtSecret, userHandler.UserRepo)) // attach the JWT middleware
	{
		protectedGroup.GET("/users", userHandler.GetUsers)
		protectedGroup.GET("/me", userHandler.GetMe)
		protectedGroup.POST("/logout", authHandler.Logout)

	}
}
