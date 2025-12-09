package com.neuva.auth.controller;

import com.neuva.auth.dto.AuthResponse;
import com.neuva.auth.dto.LoginRequest;
import com.neuva.auth.dto.RegisterRequest;
import com.neuva.auth.model.User;
import com.neuva.auth.model.UserStatus;
import com.neuva.auth.repository.UserRepository;
import com.neuva.auth.security.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final UserRepository userRepo;
    private final PasswordEncoder encoder;
    private final JwtService jwt;

    @PostMapping("/register")
    public String register(@RequestBody RegisterRequest req){
        if(userRepo.existsByEmail(req.email()))
            return "Email already exists";

        User user = User.builder()
                .email(req.email())
                .password(encoder.encode(req.password()))
                .displayName(req.displayName())
                .status(UserStatus.ACTIVE)
                .build();

        userRepo.save(user);
        return "Registered successfully";
    }

    @PostMapping("/login")
    public AuthResponse login(@RequestBody LoginRequest req){

        User user = userRepo.findByEmail(req.email())
                .orElseThrow(() -> new RuntimeException("User not found"));

        if(!encoder.matches(req.password(), user.getPassword()))
            throw new RuntimeException("Incorrect password");

        String token = jwt.generateToken(user.getId(), user.getEmail());
        return new AuthResponse(token);
    }
}

