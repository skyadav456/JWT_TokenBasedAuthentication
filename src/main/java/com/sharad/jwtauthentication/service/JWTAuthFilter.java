package com.sharad.jwtauthentication.service;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
public class JWTAuthFilter extends OncePerRequestFilter {

    @Autowired
    private JWTService jwtService;
    @Autowired
    private CustomUserService userDetailsService;


    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        String header = request.getHeader("Authorization");
        String token = null;
        String username = null;

        // 1. read jwt header

        if(header!=null && header.startsWith("Bearer ")){
            token =header.substring(7);
            // 2 extract Username
            username= jwtService.extractUsernameFromToken(token);
        }
        // Validate Token

        //  If we got an username AND user is not already authenticated
        if(username!=null && SecurityContextHolder.getContext().getAuthentication()==null){
            UserDetails userDetails=userDetailsService.loadUserByUsername(username);     //  Load user from DB
            // validate the token against loader user
           if(jwtService.validateToken(token,userDetails)){
                UsernamePasswordAuthenticationToken authenticationToken= new  UsernamePasswordAuthenticationToken(
                        userDetails, null, userDetails.getAuthorities());

                authenticationToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                // Store in SecurityContext → user is now "logged in"
                SecurityContextHolder.getContext().setAuthentication(authenticationToken);
            }
        }
        // Always continue the chain
        filterChain.doFilter(request,response);


    }
}
