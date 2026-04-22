package handlers

import (
	"net/http"
	"user-auth-service/models"
	"user-auth-service/repository"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// UserHandler handles user-related HTTP requests that require authentication.
type UserHandler struct {
	UserRepo *repository.UserRepository
}

// NewUserHandler creates a new UserHandler with the required UserRepository.
func NewUserHandler(userRepo *repository.UserRepository) *UserHandler {
	return &UserHandler{UserRepo: userRepo}
}

// GetUsers handles GET /api/v1/users (protected route)
// Returns a list of all registered users, excluding their password hashes.
func (h *UserHandler) GetUsers(c *gin.Context) {
	users, err := h.UserRepo.GetAllUsers()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"status":  "error",
			"message": "Failed to retrieve users: " + err.Error(),
			"data":    nil,
		})
		return
	}

	// Return an empty array (not null) if no users exist yet — better for API consumers
	if users == nil {
		users = []models.User{}
	}

	c.JSON(http.StatusOK, gin.H{
		"status":  "success",
		"message": "Users retrieved successfully",
		"data":    users,
	})
}

func (h *UserHandler) GetMe(c *gin.Context) {
	// 1. Get the entire "claims" object from the middleware
	claimsVal, exists := c.Get("claims")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{
			"status":  "error",
			"message": "Authorization claims not found",
		})
		return
	}

	claims, ok := claimsVal.(jwt.MapClaims)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{
			"status":  "error",
			"message": "Internal error: invalid claims format",
		})
		return
	}

	// 3. Extract the user_id from the map
	userID := claims["user_id"].(string)

	// 4. Now call your repository!
	user, err := h.UserRepo.GetUserByID(userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"status":  "error",
			"message": "Error fetching profile: " + err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"status":  "success",
		"message": "User profile retrieved",
		"data":    user,
	})
}
