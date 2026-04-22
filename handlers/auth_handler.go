package handlers

import (
	"database/sql"
	"net/http"
	"regexp"
	"strings"
	"time"
	"user-auth-service/models"
	"user-auth-service/repository"
	"user-auth-service/utils"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

var validEmail = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

var validUsername = regexp.MustCompile(`^[a-zA-Z0-9_\-]+$`)
var hasLetter = regexp.MustCompile(`[a-zA-Z]`)

var validName = regexp.MustCompile(`^[a-zA-Z\s]+$`)

var validDOB = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

var hasUppercase = regexp.MustCompile(`[A-Z]`)

var hasDigit = regexp.MustCompile(`[0-9]`)

var hasSpecialChar = regexp.MustCompile(`[!@#$%^&*()\-_=+\[\]{};:'",.<>?/\\|` + "`" + `~]`)

// validGender restricts gender to known values
var allowedGenders = map[string]bool{
	"male":   true,
	"female": true,
	"other":  true,
}

// AuthHandler handles authentication-related HTTP requests.
type AuthHandler struct {
	UserRepo  *repository.UserRepository
	AuthRepo  *repository.AuthRepository
	JWTSecret string
}

// NewAuthHandler creates a new AuthHandler with the required dependencies.
func NewAuthHandler(userRepo *repository.UserRepository, authRepo *repository.AuthRepository, jwtSecret string) *AuthHandler {
	return &AuthHandler{
		UserRepo:  userRepo,
		AuthRepo:  authRepo,
		JWTSecret: jwtSecret,
	}
}

// SignUp handles POST /api/v1/auth/signup
func (h *AuthHandler) SignUp(c *gin.Context) {
	var req models.SignUpRequest

	// Bind JSON body to the SignUpRequest struct; return 400 if malformed JSON
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "Invalid request body: " + err.Error(),
			"data":    nil,
		})
		return
	}

	// ── Step 1: Check all fields are non-empty ────────────────────────────────
	if req.FirstName == "" || req.LastName == "" || req.Username == "" ||
		req.DateOfBirth == "" || req.Email == "" || req.Password == "" || req.Gender == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "All fields are required: first_name, last_name, username, date_of_birth, email, password, gender",
			"data":    nil,
		})
		return
	}

	// ── Step 2: Validate first_name — letters and spaces only, no emails/numbers
	if !validName.MatchString(req.FirstName) {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "first_name must contain letters only (no numbers, emails, or special characters)",
			"data":    nil,
		})
		return
	}

	// ── Step 3: Validate last_name — letters and spaces only
	if !validName.MatchString(req.LastName) {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "last_name must contain letters only (no numbers, emails, or special characters)",
			"data":    nil,
		})
		return
	}

	// ── Step 4: Validate username — length, characters, and must contain a letter
	if len(req.Username) < 3 {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "username must be at least 3 characters long",
			"data":    nil,
		})
		return
	}
	if !validUsername.MatchString(req.Username) {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "username must contain only letters, numbers, underscores, or hyphens. No spaces or @ symbols allowed",
			"data":    nil,
		})
		return
	}
	if !hasLetter.MatchString(req.Username) {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "username must contain at least one letter",
			"data":    nil,
		})
		return
	}

	// ── Step 5: Validate email — must match standard email format
	if !validEmail.MatchString(req.Email) {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "email must be a valid email address (e.g. user@example.com)",
			"data":    nil,
		})
		return
	}

	// ── Step 6: Validate date_of_birth — must be YYYY-MM-DD format
	if !validDOB.MatchString(req.DateOfBirth) {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "date_of_birth must be in YYYY-MM-DD format (e.g. 1990-01-15)",
			"data":    nil,
		})
		return
	}

	// ── Step 7: Validate password — strong password rules
	if len(req.Password) < 8 {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "password must be at least 8 characters long",
			"data":    nil,
		})
		return
	}
	if !hasUppercase.MatchString(req.Password) {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "password must contain at least one uppercase letter (A-Z)",
			"data":    nil,
		})
		return
	}
	if !hasDigit.MatchString(req.Password) {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "password must contain at least one number (0-9)",
			"data":    nil,
		})
		return
	}
	if !hasSpecialChar.MatchString(req.Password) {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "password must contain at least one special character (e.g. !@#$%^&*)",
			"data":    nil,
		})
		return
	}

	// ── Step 8: Validate gender — must be male, female, or other
	if !allowedGenders[strings.ToLower(req.Gender)] {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "gender must be one of: male, female, other",
			"data":    nil,
		})
		return
	}

	// Hash the plain-text password before storing it
	hashedPassword, err := h.AuthRepo.HashPassword(req.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"status":  "error",
			"message": "Failed to hash password",
			"data":    nil,
		})
		return
	}

	// Build the User model to insert into the database
	user := models.User{
		ID:           uuid.New().String(),
		FirstName:    req.FirstName,
		LastName:     req.LastName,
		Username:     req.Username,
		DateOfBirth:  req.DateOfBirth,
		Email:        req.Email,
		PasswordHash: hashedPassword,
		Gender:       strings.ToLower(req.Gender), // normalize gender to lowercase
		CreatedAt:    time.Now(),
	}

	// Persist the user; a duplicate username/email causes a DB-level unique constraint error
	if err := h.UserRepo.CreateUser(user); err != nil {
		// Check for PostgreSQL unique constraint violation (error code 23505)
		if strings.Contains(err.Error(), "unique constraint") || strings.Contains(err.Error(), "duplicate key") {
			c.JSON(http.StatusConflict, gin.H{
				"status":  "error",
				"message": "A user with this username or email already exists",
				"data":    nil,
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{
			"status":  "error",
			"message": "Failed to create user: " + err.Error(),
			"data":    nil,
		})
		return
	}

	// Return 201 Created on success
	c.JSON(http.StatusCreated, gin.H{
		"status":  "success",
		"message": "User registered successfully",
		"data": gin.H{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
		},
	})
}

// Login handles POST /api/v1/auth/login
func (h *AuthHandler) Login(c *gin.Context) {
	var req models.LoginRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "Invalid request body: " + err.Error(),
		})
		return
	}

	if req.Identifier == "" || req.Password == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "Both identifier and password are required",
		})
		return
	}

	// 1. Look up the user by username or email
	user, err := h.UserRepo.GetUserByUsernameOrEmail(req.Identifier)
	if err != nil {
		if err == sql.ErrNoRows {
			c.JSON(http.StatusUnauthorized, gin.H{"status": "error", "message": "Invalid credentials"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"status": "error", "message": "Database error: " + err.Error()})
		return
	}

	// 2. Compare password hash
	if !h.AuthRepo.CheckPasswordHash(req.Password, user.PasswordHash) {
		c.JSON(http.StatusUnauthorized, gin.H{"status": "error", "message": "Invalid credentials"})
		return
	}

	// 3. Generate a signed JWT token
	token, err := utils.GenerateToken(user.ID, user.Username, h.JWTSecret)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"status": "error", "message": "Failed to generate token"})
		return
	}

	// 4. Save the session to the DB (ONLY ONCE)
	expiresAt := time.Now().Add(24 * time.Hour)
	err = h.UserRepo.SaveSession(user.ID, token, expiresAt)
	if err != nil {
		// This will catch if the table is missing or has an error!
		c.JSON(http.StatusInternalServerError, gin.H{"status": "error", "message": "Failed to save session: " + err.Error()})
		return
	}

	// 5. Success response
	c.Header("Authorization", "Bearer "+token)
	c.JSON(http.StatusOK, gin.H{
		"status":  "success",
		"message": "Login successful",
		"data": gin.H{
			"token": token,
			"user": gin.H{
				"id":       user.ID,
				"username": user.Username,
				"email":    user.Email,
			},
		},
	})
}

// Logout handles POST /api/v1/logout?user_id=<uuid>
// Requires a valid Bearer token in Authorization header (enforced by middleware).
// Marks all active sessions for the given user as deleted (sets deleted_at = NOW()).
func (h *AuthHandler) Logout(c *gin.Context) {
	// 1. Read user_id from query param
	userID := c.Query("user_id")
	if userID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  "error",
			"message": "user_id query parameter is required",
		})
		return
	}

	// 2. Soft-delete all active sessions for this user (sets deleted_at = NOW())
	err := h.UserRepo.DeleteAllSessions(userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"status":  "error",
			"message": "Failed to revoke sessions: " + err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"status":  "success",
		"message": "All sessions for user have been revoked. User is now logged out.",
	})
}


