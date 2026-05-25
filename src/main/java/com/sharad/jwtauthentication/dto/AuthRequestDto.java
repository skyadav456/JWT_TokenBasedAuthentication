package com.sharad.jwtauthentication.dto;

import lombok.Data;

@Data
public class AuthRequestDto {

    private String username;
    private String password;
}
