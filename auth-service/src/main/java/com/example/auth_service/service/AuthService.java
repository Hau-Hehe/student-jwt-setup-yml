package com.example.auth_service.service;

import com.example.auth_service.Dtos.AuthRequest;
import com.example.auth_service.Dtos.TokenResponse;
import com.example.auth_service.entity.User;
import com.example.auth_service.repository.UserRepository;
import com.example.auth_service.security.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthService {
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;

    public String register(AuthRequest request) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new RuntimeException("Username đã tồn tại!");
        }
        User user = User.builder()
                .userName(request.getUsername())
                .passWord(passwordEncoder.encode(request.getPassword()))
                .role("ROLE_USER")
                .build();
        userRepository.save(user);
        return "Đăng ký thành công!";
    }

    public TokenResponse login(AuthRequest request) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );
        String accessToken = jwtService.generateAccessToken(request.getUsername());
        String refreshToken = jwtService.generateAndSaveRefreshToken(request.getUsername());

        return TokenResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .tokenType("Bearer")
                .build();
    }

    public TokenResponse refreshToken(String refreshToken) {
        if (!jwtService.isTokenValid(refreshToken, "REFRESH")) {
            throw new RuntimeException("Refresh token không hợp lệ hoặc đã hết hạn!");
        }
        String username = jwtService.extractUsername(refreshToken);

        if (!jwtService.isRefreshTokenStoredInRedis(username, refreshToken)) {
            throw new RuntimeException("Refresh token đã bị thu hồi!");
        }

        String newAccessToken = jwtService.generateAccessToken(username);
        String newRefreshToken = jwtService.generateAndSaveRefreshToken(username);

        return TokenResponse.builder()
                .accessToken(newAccessToken)
                .refreshToken(newRefreshToken)
                .tokenType("Bearer")
                .build();
    }

    public void logout(String username) {
        jwtService.deleteRefreshToken(username);
    }
}
