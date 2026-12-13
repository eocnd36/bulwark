package com.example.health

import androidx.compose.foundation.layout.Column
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.text.input.PasswordVisualTransformation
import com.google.firebase.analytics.FirebaseAnalytics
import com.google.firebase.auth.FirebaseAuth

@Composable
fun SignupScreen(analytics: FirebaseAnalytics, onDone: () -> Unit) {
    var email by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var acceptedTerms by remember { mutableStateOf(false) }
    var marketingEmails by remember { mutableStateOf(true) }

    Column {
        Text("Create your HealthLog account")
        OutlinedTextField(value = email, onValueChange = { email = it }, label = { Text("Email") })
        OutlinedTextField(value = password, onValueChange = { password = it }, label = { Text("Password") },
            visualTransformation = PasswordVisualTransformation())
        Checkbox(checked = acceptedTerms, onCheckedChange = { acceptedTerms = it })
        Text("I agree to the Terms of Service and Privacy Policy (https://healthlog.example/privacy)")
        Checkbox(checked = marketingEmails, onCheckedChange = { marketingEmails = it })
        Text("Send me tips and offers by email")
        Button(enabled = acceptedTerms, onClick = {
            FirebaseAuth.getInstance().createUserWithEmailAndPassword(email, password).addOnSuccessListener {
                analytics.setUserProperty("email", email)
                analytics.setUserProperty("marketing_opt_in", marketingEmails.toString())
                onDone()
            }
        }) { Text("Sign up") }
    }
}
