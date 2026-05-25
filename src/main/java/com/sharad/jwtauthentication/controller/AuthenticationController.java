package com.sharad.jwtauthentication.controller;

import com.sharad.jwtauthentication.dto.AuthRequestDto;
import com.sharad.jwtauthentication.dto.AuthResponseDto;
import com.sharad.jwtauthentication.service.CustomUserService;
import com.sharad.jwtauthentication.service.JWTAuthFilter;
import com.sharad.jwtauthentication.service.JWTService;
import org.apache.catalina.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
public class AuthenticationController {

    @Autowired
    private AuthenticationManager authenticationManager;
    @Autowired
    private JWTService jwtService;
    @Autowired
    private CustomUserService userDetailsService;

    @PostMapping("login")
    public ResponseEntity<AuthResponseDto> login(
            @RequestBody AuthRequestDto authRequestDto) {

        //1. authenticate username and password
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        authRequestDto.getUsername(),
                        authRequestDto.getPassword() )
        );
        // 2.  load user
        UserDetails userDetails=userDetailsService.loadUserByUsername(
                authRequestDto.getUsername());
        // 3. generate jwt token
       String token= jwtService.generateToken(userDetails);
       // 4. return token
        return new ResponseEntity<>(new AuthResponseDto(token), HttpStatus.CREATED);

       // return ResponseEntity.ok(new AuthResponseDto(token));

    }
}









