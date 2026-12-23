# BYTEFORGE — Desktop Authentication App

A modern, dark-themed Python Tkinter desktop authentication application with SQLite storage, salted PBKDF2 password hashing, and Brevo email OTP password recovery.

## Features

- **Animated Dark-Tech UI**
  - Smooth floating particle and connecting-line canvas background
  - Glowing rounded card interface with custom vector-icon input fields
  - Show/Hide password toggle, focus highlights, and Enter-key form submission
- **Secure Authentication**
  - Login using either **Username** or **Email**
  - Salted `PBKDF2-HMAC-SHA256` password hashing (`hashlib` + `secrets`)
  - Unique username and email enforcement with regex email validation
- **Email OTP Password Reset**
  - Cryptographically secure 6-digit OTP generation via `secrets`
  - Email delivery through the Brevo Transactional Email API
  - Live countdown timer with automatic OTP expiry handling
  - **Resend OTP** button that unlocks automatically once the timer ends
- **Local SQLite Database**
  - Automatically creates `users.db` and the `users` table on first launch

## Tech Stack

- **Language:** Python 3
- **GUI:** Tkinter
- **Database:** SQLite3
- **Email API:** Brevo (via `requests`)

## Installation & Setup

1. **Clone the repository**
   ```bash
   git clone [https://github.com/Prab772004/BYTEFORGE-Auth-App.git](https://github.com/Prab772004/BYTEFORGE-Auth-App.git)
   cd BYTEFORGE-Auth-App
