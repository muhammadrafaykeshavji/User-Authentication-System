package middleware

import (
	"net/http"
	"strings"
	"user-auth-service/repository"
	"user-auth-service/utils"

	"github.com/gin-gonic/gin"
)

// AuthMiddleware returns a Gin middleware function that protects routes
// by requiring a valid Bearer JWT in the Authorization header.
func AuthMiddleware(jwtSecret string, userRepo *repository.UserRepository) gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")

		// 1. Missing Header: Keep this as 401 (Unauthorized)
		if authHeader == "" || !strings.HasPrefix(authHeader, "Bearer ") {
			c.JSON(http.StatusUnauthorized, gin.H{
				"status":  "error",
				"message": "Authorization header missing or malformed.",
			})
			c.Abort()
			return
		}

		tokenString := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))

		// 2. JWT Validation: Still counts as 401
		claims, err := utils.ValidateToken(tokenString, jwtSecret)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{
				"status":  "error",
				"message": "Invalid token: " + err.Error(),
			})
			c.Abort()
			return
		}

		isValid, err := userRepo.ValidateSession(tokenString)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"status":  "error",
				"message": "Database error: " + err.Error(),
			})
			c.Abort()
			return
		}

		if !isValid {
			c.JSON(http.StatusForbidden, gin.H{
				"status":  "error",
				"message": "Session has been revoked",
			})
			c.Abort()
			return
		}

		c.Set("claims", claims)
		c.Next()
	}
}
