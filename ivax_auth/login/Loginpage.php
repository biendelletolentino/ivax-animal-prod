<?php
// session_start();
require_once __DIR__ . '/../config/session.php';

if (!empty($_SESSION['logged_in']) && $_SESSION['logged_in'] === true) {
    $redirectMap = [
        'Admin'   => '../admin/admin_dashboard.php',
        'Patient' => '../patient/patient_dashboard.php',
        'Staff'   => '../staff/staff_dashboard.php',
    ];

    $role = $_SESSION['role'] ?? '';

    if (isset($redirectMap[$role])) {
        header('Location: ' . $redirectMap[$role]);
        exit;
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>iVAX Medical Solutions</title>
  <link rel="icon" type="image/x-icon" href="../../resources/favicon.ico">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
  <!-- SweetAlert2 -->
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/sweetalert2@11/dist/sweetalert2.min.css">
</head>
<body>

  <!-- ── Role Selection Screen ── -->
  <div id="roleSelectionScreen">
    <div class="logo-circle">
      <img src="../../resources/login-ivax-logo.png" alt="iVAX Logo">
    </div>

    <h2 class="role-title">Welcome to Ivax Medical Solution Portal</h2>
    <p class="role-subtitle">Please select your role to access the system.</p>

    <div class="role-cards-container">
      <div class="role-card" onclick="showLogin('Patient')">
        <i class="fa-solid fa-hospital-user"></i>
        <span>Patient</span>
      </div>
      <div class="role-card" onclick="showLogin('Staff')">
        <i class="fa-solid fa-user-nurse"></i>
        <span>Staff</span>
      </div>
      <div class="role-card" onclick="showLogin('Admin')">
        <i class="fa-solid fa-user-tie"></i>
        <span>Admin</span>
      </div>
    </div>

    <div class="logo-circle" onclick="window.location.href='../../index.html';"
         style="margin-top:1rem;width:50px;height:50px;" title="Go back">
      <i class="fa-solid fa-arrow-left" style="font-size:1.25rem;color:#333;"></i>
    </div>
  </div>

  <!-- ── Login Form Screen ── -->
  <div id="loginFormScreen">
    <div class="login-wrapper">
      <div class="logo-circle" onclick="goBackToRoles()" title="Go back">
        <img src="../../resources/login-ivax-logo.png" alt="iVAX Logo">
      </div>

      <h2 id="loginTitle" class="login-heading">Login as...</h2>

      <!-- NOTE: no <form> action — we submit via fetch -->
      <div id="loginForm">
        <div class="login-input-group">
          <input id="usernameInput" type="text" placeholder="Username:" autocomplete="username">
        </div>
        <div class="login-input-group password-input-wrapper">
          <input id="passwordInput" type="password" placeholder="Password:" autocomplete="current-password">
          <i id="togglePassword" class="fa-solid fa-eye password-toggle-icon" onclick="togglePasswordVisibility()"></i>
        </div>
        <button id="loginBtn" class="btn-submit" onclick="submitLogin()">Login</button>
      </div>

      <div class="logo-circle" onclick="goBackToRoles()"
           style="margin-top:1rem;width:50px;height:50px;" title="Go back">
        <i class="fa-solid fa-arrow-left" style="font-size:1.25rem;color:#333;"></i>
      </div>
    </div>
  </div>

  <!-- SweetAlert2 JS -->
  <script src="https://cdn.jsdelivr.net/npm/sweetalert2@11"></script>

  <script>
    let currentRole = null;

    // ── Shared SweetAlert2 theme defaults ────────────────────────────────────
    const swalBase = {
      confirmButtonColor: '#008ecc',
      customClass: { popup: 'swal-ivax' }
    };

    function showLogin(role) {
      currentRole = role;
      document.getElementById('roleSelectionScreen').style.display = 'none';
      document.getElementById('loginFormScreen').style.display    = 'flex';
      document.getElementById('loginTitle').innerText = 'Login as ' + role;
      document.getElementById('usernameInput').value  = '';
      document.getElementById('passwordInput').value  = '';
      document.getElementById('passwordInput').type   = 'password';
      const toggleIcon = document.getElementById('togglePassword');
      toggleIcon.classList.remove('fa-eye-slash');
      toggleIcon.classList.add('fa-eye');
    }

    function goBackToRoles() {
      document.getElementById('loginFormScreen').style.display    = 'none';
      document.getElementById('roleSelectionScreen').style.display = 'flex';
    }

    function togglePasswordVisibility() {
      const passwordInput = document.getElementById('passwordInput');
      const toggleIcon    = document.getElementById('togglePassword');

      if (passwordInput.type === 'password') {
        passwordInput.type = 'text';
        toggleIcon.classList.remove('fa-eye');
        toggleIcon.classList.add('fa-eye-slash');
      } else {
        passwordInput.type = 'password';
        toggleIcon.classList.remove('fa-eye-slash');
        toggleIcon.classList.add('fa-eye');
      }
    }

    async function submitLogin() {
      const username = document.getElementById('usernameInput').value.trim();
      const password = document.getElementById('passwordInput').value.trim();

      // ── Empty-field validation ─────────────────────────────────────────────
      if (!username || !password) {
        Swal.fire({
          ...swalBase,
          icon:  'warning',
          title: 'Missing Fields',
          text:  'Please enter both username and password.',
        });
        return;
      }

      const btn = document.getElementById('loginBtn');
      btn.disabled    = true;
      btn.textContent = 'Logging in…';

      // ── Loading indicator ─────────────────────────────────────────────────
      Swal.fire({
        ...swalBase,
        title:            'Authenticating…',
        text:             'Please wait a moment.',
        allowOutsideClick: false,
        showConfirmButton: false,
        didOpen:          () => Swal.showLoading(),
      });

      try {
        const formData = new FormData();
        formData.append('role',     currentRole);
        formData.append('username', username);
        formData.append('password', password);

        const response = await fetch('../auth/login.php', {
          method: 'POST',
          body:   formData,
        });

        const data = await response.json();

        if (data.success) {
          // ── Success ──────────────────────────────────────────────────────
          Swal.fire({
            ...swalBase,
            icon:              'success',
            title:             'Login Successful',
            text:              'Redirecting you now…',
            timer:             1500,
            timerProgressBar:  true,
            showConfirmButton: false,
          }).then(() => {
            window.location.href = data.redirect;
          });

        } else {
          // ── Distinguish lockout vs. wrong credentials ─────────────────
               const isLockout = data.locked ?? false;

          Swal.fire({
            ...swalBase,
            icon:             isLockout ? 'warning' : 'error',
            title:            isLockout ? 'Login Temporarily Disabled' : 'Login Failed',
            text:             data.message || 'Invalid credentials. Please try again.',
            confirmButtonText: isLockout ? 'Back' : 'Try Again',  
            ...(isLockout && { confirmButtonColor: '#d97706' }),
          });
        }

      } catch (err) {
        // ── Network / parse error ─────────────────────────────────────────
        Swal.fire({
          ...swalBase,
          icon:  'error',
          title: 'Connection Error',
          text:  'Unable to reach the server. Please check your connection and try again.',
          confirmButtonColor: '#d33',
        });
      } finally {
        btn.disabled    = false;
        btn.textContent = 'Login';
      }
    }

    // ── Enter key support ─────────────────────────────────────────────────────
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && document.getElementById('loginFormScreen').style.display === 'flex') {
        submitLogin();
      }
    });
  </script>

  <style>
    body {
      margin: 0;
      padding: 0;
      min-height: 100vh;
      font-family: system-ui, -apple-system, sans-serif;
    }

    .logo-circle {
      width: 140px;
      height: 140px;
      background-color: #fff;
      border-radius: 50%;
      display: flex;
      align-items: center;
      justify-content: center;
      margin: 0 auto;
      border: 1px solid #ddd;
      box-shadow: 0 2px 10px rgba(0,0,0,0.05);
      cursor: pointer;
    }
    .logo-circle img { max-width: 75%; height: auto; }

    /* ── Role Selection ── */
    #roleSelectionScreen {
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      background-color: #fff;
    }
    .role-title    { font-size: 1.25rem; font-weight: 600; margin-top: 1.5rem; color: #111; }
    .role-subtitle { color: #555; margin-bottom: 2.5rem; }
    .role-cards-container { display: flex; gap: 2rem; flex-wrap: wrap; justify-content: center; }

    .role-card {
      width: 120px; height: 120px;
      border: 1px solid #444; border-radius: 12px;
      display: flex; flex-direction: column;
      align-items: center; justify-content: center;
      cursor: pointer; background: #fff;
      transition: all 0.2s ease;
      text-decoration: none; color: #111;
    }
    .role-card:hover { background-color: #f8f9fa; transform: translateY(-2px); }
    .role-card i     { font-size: 2.5rem; margin-bottom: 0.5rem; color: #333; }
    .role-card span  { font-weight: 600; font-size: 0.95rem; }

    /* ── Login Form ── */
    #loginFormScreen {
      display: none;
      min-height: 100vh;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      background: url('../../resources/login-bg-image.png') center center / cover no-repeat;
      background-color: #c9e6f2;
    }
    .login-wrapper  { width: 100%; max-width: 320px; text-align: center; }
    .login-heading  { font-size: 1.2rem; font-weight: 600; margin: 1.5rem 0; color: #111; }
    .login-input-group { margin-bottom: 1rem; }
    .login-input-group input {
      width: 100%; padding: 0.6rem 0.8rem;
      border: 1px solid #888; border-radius: 6px;
      font-size: 0.95rem; outline: none;
    }
    .login-input-group input:focus {
      border-color: #008ecc;
      box-shadow: 0 0 0 2px rgba(0,142,204,0.2);
    }

    /* ── Password toggle icon ── */
    .password-input-wrapper {
      position: relative;
    }
    .password-input-wrapper input {
      padding-right: 2.4rem; /* room for the icon */
    }
    .password-toggle-icon {
      position: absolute;
      top: 50%;
      right: 0.8rem;
      transform: translateY(-50%);
      color: #777;
      cursor: pointer;
      font-size: 0.95rem;
      transition: color 0.2s;
    }
    .password-toggle-icon:hover {
      color: #008ecc;
    }

    .btn-submit {
      background-color: #008ecc; color: white;
      border: none; border-radius: 6px;
      padding: 0.5rem 2rem; font-size: 1rem;
      font-weight: 500; margin-top: 0.5rem;
      width: 180px; transition: background-color 0.2s;
    }
    .btn-submit:hover    { background-color: #007bb5; }
    .btn-submit:disabled { background-color: #aaa; cursor: not-allowed; }

    /* ── SweetAlert2 branding tweak ── */
    .swal-ivax.swal2-popup {
      border-radius: 12px;
      font-family: system-ui, -apple-system, sans-serif;
    }
  </style>

</body>
</html>