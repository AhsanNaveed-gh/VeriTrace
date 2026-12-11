using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using VeriTrace.API.DTOs;
using VeriTrace.Domain.Entities;
using VeriTrace.Domain.Enums;
using VeriTrace.Infrastructure.Data;

namespace VeriTrace.API.Controllers;

[ApiController]
[Route("api/v1/auth")]
public class AuthController : ControllerBase
{
    private readonly VeriTraceAppDbContext _db;
    private readonly IConfiguration _config;

    public AuthController(VeriTraceAppDbContext db, IConfiguration config)
    {
        _db = db;
        _config = config;
    }
    [HttpPost("register")]
    public async Task<IActionResult> Register([FromBody] RegisterRequest request)
    {
        // 1. Check if the username is already taken (our DB has a unique index on this)
        if (await _db.Users.AnyAsync(u => u.Username == request.Username))
        {
            return BadRequest(new { message = "Username already exists." });
        }

        // 2. Parse the role. If null or invalid, default to Investigator.
        UserRole role = UserRole.Investigator;
        if (!string.IsNullOrEmpty(request.Role) && Enum.TryParse<UserRole>(request.Role, true, out var parsedRole))
        {
            role = parsedRole;
        }

        // 3. Create the User entity and hash the password using BCrypt
        var user = new User
        {
            Username = request.Username,
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(request.Password),
            Role = role
        };

        // 4. Save to PostgreSQL
        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        return Ok(new { message = "User registered successfully.", userId = user.Id });
    }

    [HttpPost("token")]
    public async Task<IActionResult> Login([FromBody] LoginRequest request)
    {
        // 1. Find the user by username
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == request.Username);

        // 2. Check if user exists AND password matches the hash in the DB
        if (user == null || !BCrypt.Net.BCrypt.Verify(request.Password, user.PasswordHash))
        {
            return Unauthorized(new { message = "Invalid credentials." });
        }

        // 3. Generate the JWT Token
        var tokenHandler = new JwtSecurityTokenHandler();
        
        // Get the secret key from appsettings.json (we will add this next)
        var keyString = _config["Jwt:Key"] ?? throw new Exception("JWT Key is missing in appsettings.json");
        var key = Encoding.UTF8.GetBytes(keyString);

        // Define the claims (the data embedded inside the token)
        var claims = new[]
        {
            new Claim(ClaimTypes.Name, user.Username),
            new Claim(ClaimTypes.Role, user.Role.ToString()),
            new Claim("uid", user.Id.ToString()) // Custom claim for User ID
        };

        // Create the token descriptor
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(claims),
            Expires = DateTime.UtcNow.AddHours(8), // Token valid for 8 hours
            SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(key), SecurityAlgorithms.HmacSha256Signature)
        };

        // Generate the actual token string
        var token = tokenHandler.CreateToken(tokenDescriptor);
        var tokenString = tokenHandler.WriteToken(token);

        return Ok(new
        {
            token = tokenString,
            username = user.Username,
            role = user.Role.ToString()
        });
    }
}