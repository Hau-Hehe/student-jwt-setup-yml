package com.example.auth_service.Dtos;

import lombok.Data;

@Data
public class RefreshTokenRequest {
    private String refreshToken;
}
