<?php
$full_name = htmlspecialchars($_SESSION['full_name'] ?? 'Patient');
$role      = htmlspecialchars($_SESSION['role']      ?? 'Patient');

$image_url = $_SESSION['profile_image'] ?? '';
if ($image_url !== '') {
    $image_url = '/' . trim($_SERVER['SCRIPT_NAME'], '/');
    // $image_url = '/Ivax_Medical_Solution/' . ltrim($_SESSION['profile_image'], '/');
    $image_url = '/' . ltrim($_SESSION['profile_image'], '/');
} else {
    $image_url = null;
}
?>

<div class="top-header">
    <!-- Mobile-only hamburger — toggles the off-canvas sidebar defined in patient-sidebar.php -->
    <button type="button" class="sidebar-toggle-btn" id="sidebarToggleBtn" aria-label="Open menu" title="Menu">
        <i class="fa-solid fa-bars"></i>
    </button>

    <div class="user-profile">
        <div class="profile-img-wrapper">
            <?php if ($image_url): ?>
                <img src="<?= htmlspecialchars($image_url) ?>" alt="<?= $full_name ?>" class="profile-img">
            <?php else: ?>
                <div class="profile-img-fallback-bg">
                    <i class="fa-solid fa-user-tie fs-2 text-secondary profile-img-icon-fallback"></i>
                </div>
            <?php endif; ?>
        </div>

        <div class="user-info">
            <span class="username"><?= $full_name ?></span>
            <span class="role"><?= $role ?></span>
        </div>

        <div class="profile-img-dropdown">
            <div class="dropdown-menu image-options">
                <a href="#" class="dropdown-item upload-btn">
                    <i class="fa-solid fa-upload"></i> Upload Photo
                </a>
                <a href="#" class="dropdown-item remove-btn">
                    <i class="fa-solid fa-trash-can"></i> Remove Photo
                </a>
            </div>
        </div>

        <div class="profile-dropdown">
            <i class="fa-solid fa-chevron-down profile-dropdown-icon"></i>
            <div class="dropdown-menu user-options">
                <a href="../../index.html" class="dropdown-item homepage">
                    <i class="fa-solid fa-house"></i> Go back to Homepage
                </a>
                <a href="#" class="dropdown-item change-credentials-btn" id="changeCredentialsTrigger"
                   data-bs-toggle="modal" data-bs-target="#changeCredentialsModal">
                    <i class="fa-solid fa-key"></i> Change Username / Password
                </a>
                <a href="../auth/logout.php" class="dropdown-item logout">
                    <i class="fa-solid fa-right-from-bracket"></i> Logout
                </a>
            </div>
        </div>
    </div>
</div>

<div class="modal fade" id="changeCredentialsModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-dialog-centered">
        <div class="modal-content border-0 shadow rounded-4">
            <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                <h5 class="modal-title fw-bold text-dark">
                    <i class="fa-solid fa-key me-2"></i>Change Username / Password
                </h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
            </div>
            <form id="changeCredentialsForm" autocomplete="off">
                <div class="modal-body px-4 py-3">
                    <div id="credAlert" class="alert d-none small mb-3" role="alert"></div>
                    <div class="mb-3">
                        <label class="form-label small text-secondary fw-semibold">
                            Current Password <span class="text-danger">*</span>
                        </label>
                        <input type="password" id="cred_current_password" class="form-control"
                               required autocomplete="current-password" placeholder="Confirm it's you">
                    </div>
                    <hr class="my-3">
                    <p class="text-muted small mb-2">Leave a field blank to keep it unchanged.</p>
                    <div class="mb-3">
                        <label class="form-label small text-secondary fw-semibold">New Username</label>
                        <input type="text" id="cred_new_username" class="form-control"
                               placeholder="Leave blank to keep current username" autocomplete="username">
                    </div>
                    <div class="mb-3">
                        <label class="form-label small text-secondary fw-semibold">New Password</label>
                        <input type="password" id="cred_new_password" class="form-control"
                               placeholder="Leave blank to keep current password" minlength="8" autocomplete="new-password">
                    </div>
                    <div class="mb-1">
                        <label class="form-label small text-secondary fw-semibold">Confirm New Password</label>
                        <input type="password" id="cred_confirm_password" class="form-control"
                               placeholder="Re-enter new password" minlength="8" autocomplete="new-password">
                    </div>
                </div>
                <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                    <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" class="btn btn-primary rounded-3 px-4 py-2 fw-medium" id="credSaveBtn">
                        <i class="fa-solid fa-floppy-disk me-2"></i>Save Changes
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>

<script>
document.addEventListener('DOMContentLoaded', function () {
    const profileImgWrapper   = document.querySelector('.profile-img-wrapper');
    const profileImgDropdown  = document.querySelector('.profile-img-dropdown');
    const imageOptionsMenu    = profileImgDropdown?.querySelector('.image-options');

    const profileDropdown     = document.querySelector('.profile-dropdown');
    const userOptionsMenu     = profileDropdown?.querySelector('.user-options');
    const chevronIcon         = profileDropdown?.querySelector('.profile-dropdown-icon');

    // ── Mobile hamburger → delegates to patient-sidebar.php's toggle fn ────
    document.getElementById('sidebarToggleBtn')?.addEventListener('click', function (e) {
        e.stopPropagation();
        if (typeof window.ivaxToggleSidebar === 'function') {
            window.ivaxToggleSidebar();
        }
    });

    profileImgWrapper.addEventListener('click', function (e) {
        e.stopPropagation();
        e.preventDefault();
        if (imageOptionsMenu) {
            imageOptionsMenu.classList.toggle('show');
        }
    });

    profileDropdown.addEventListener('click', function (e) {
        e.stopPropagation();
        userOptionsMenu.classList.toggle('show');
        chevronIcon.classList.toggle('fa-chevron-up');
        chevronIcon.classList.toggle('fa-chevron-down');
    });

    document.addEventListener('click', function (e) {
        if (!profileImgWrapper.contains(e.target) && !profileImgDropdown.contains(e.target)) {
            if (imageOptionsMenu) imageOptionsMenu.classList.remove('show');
        }
        if (!profileDropdown.contains(e.target)) {
            userOptionsMenu?.classList.remove('show');
            chevronIcon?.classList.remove('fa-chevron-up');
            chevronIcon?.classList.add('fa-chevron-down');
        }
    });

    imageOptionsMenu?.querySelector('.upload-btn')?.addEventListener('click', async function (e) {
        e.preventDefault();
        e.stopPropagation();
        const fileInput = document.createElement('input');
        fileInput.type = 'file';
        fileInput.accept = 'image/*';
        fileInput.onchange = async (event) => {
            const file = event.target.files[0];
            if (file) {
                if (file.size > 10 * 1024 * 1024) {
                    alert('Image is too large. Please choose a photo under 10MB.');
                    return;
                }
                const formData = new FormData();
                formData.append('profile_image', file);
                try {
                    const response = await fetch('/ivax_auth/auth/upload-profile.php', {
                        method: 'POST',
                        body: formData
                    });
                    const result = await response.json();
                    if (response.ok && result.success) {
                        location.reload();
                    } else {
                        alert(result.error || 'Upload failed. Please try again.');
                    }
                } catch (err) {
                    alert('Upload failed. Check your connection and try again.');
                }
            }
        };
        fileInput.click();
    });

    imageOptionsMenu?.querySelector('.remove-btn')?.addEventListener('click', async function (e) {
        e.preventDefault();
        e.stopPropagation();
        if (!confirm('Remove profile image?')) return;
        try {
            const response = await fetch('/ivax_auth/auth/remove-profile.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'remove' })
            });
            if (response.ok) {
                location.reload();
            } else {
                alert('Failed to remove image');
            }
        } catch (err) {
            alert('Connection error');
        }
    });

    // ── Change Username / Password ────────────────────────────────────────
    const credModalEl     = document.getElementById('changeCredentialsModal');
    const credTriggerBtn  = document.getElementById('changeCredentialsTrigger');
    const credForm        = document.getElementById('changeCredentialsForm');
    const credAlert       = document.getElementById('credAlert');
    const credSaveBtn     = document.getElementById('credSaveBtn');
    const credCurrentPw   = document.getElementById('cred_current_password');
    const credNewUser     = document.getElementById('cred_new_username');
    const credNewPw       = document.getElementById('cred_new_password');
    const credConfirmPw   = document.getElementById('cred_confirm_password');

    // The .profile-dropdown click handler above calls e.stopPropagation()
    // on every click inside it, which stops this click from ever reaching
    // document — and Bootstrap's data-bs-toggle="modal" wiring only works
    // via a listener on document. So instead of relying on that data-api,
    // open the modal explicitly here (this listener runs before the
    // ancestor's, so calling stopPropagation() here also prevents the
    // dropdown from re-toggling itself open/closed underneath the modal).
    credTriggerBtn?.addEventListener('click', function (e) {
        e.preventDefault();
        e.stopPropagation();

        userOptionsMenu?.classList.remove('show');
        chevronIcon?.classList.remove('fa-chevron-up');
        chevronIcon?.classList.add('fa-chevron-down');

        bootstrap.Modal.getOrCreateInstance(credModalEl).show();
    });

    function showCredAlert(message, type) {
        credAlert.textContent = message;
        credAlert.className = 'alert alert-' + type + ' small mb-3';
    }

    credModalEl?.addEventListener('show.bs.modal', function () {
        credForm.reset();
        credAlert.className = 'alert d-none small mb-3';
        credAlert.textContent = '';
    });

    credForm?.addEventListener('submit', async function (e) {
        e.preventDefault();

        const currentPassword = credCurrentPw.value;
        const newUsername     = credNewUser.value.trim();
        const newPassword     = credNewPw.value;
        const confirmPassword = credConfirmPw.value;

        if (!currentPassword) {
            showCredAlert('Current password is required.', 'danger');
            return;
        }
        if (!newUsername && !newPassword) {
            showCredAlert('Enter a new username and/or a new password.', 'danger');
            return;
        }
        if (newPassword && newPassword.length < 8) {
            showCredAlert('New password must be at least 8 characters.', 'danger');
            return;
        }
        if (newPassword && newPassword !== confirmPassword) {
            showCredAlert('New password and confirmation do not match.', 'danger');
            return;
        }

        credSaveBtn.disabled  = true;
        credSaveBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Saving…';

        try {
            const response = await fetch('/ivax_auth/auth/reset_user_pass.php', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Requested-With': 'XMLHttpRequest'
                },
                body: JSON.stringify({
                    current_password: currentPassword,
                    new_username: newUsername,
                    new_password: newPassword
                })
            });

            const result = await response.json();

            if (response.ok && result.success) {
                showCredAlert('Credentials updated. Reloading…', 'success');
                setTimeout(() => location.reload(), 900);
            } else {
                showCredAlert(result.message || 'Update failed. Please try again.', 'danger');
            }
        } catch (err) {
            showCredAlert('Connection error. Please try again.', 'danger');
        } finally {
            credSaveBtn.disabled  = false;
            credSaveBtn.innerHTML = '<i class="fa-solid fa-floppy-disk me-2"></i>Save Changes';
        }
    });
});
</script>

<style>
.user-profile {
    display: flex;
    align-items: center;
    gap: 10px;
}

.profile-img-wrapper {
    position: relative;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 50px;
    height: 50px;
    border-radius: 50%;
    overflow: hidden;
    background: #e9ecef;
}

.profile-img-wrapper:hover::after,
.profile-img-wrapper:active::after {
    display: block;
}

.profile-img-wrapper::after {
    content: "📷";
    position: absolute;
    bottom: 5px;
    right: 0;
    font-size: 12px;
    background: rgba(0,0,0,0.6);
    color: white;
    border-radius: 50%;
    width: 18px;
    height: 18px;
    text-align: center;
    line-height: 18px;
    display: none;
}

.profile-img {
    width: 100%;
    height: 100%;
    object-fit: cover;
}

.profile-img-icon-fallback {
    width: 100%;
    height: 100%;
    display: flex;
    align-items: center;
    justify-content: center;
    color: #6c757d !important;
}

.profile-img-fallback-bg {
    width: 100%;
    height: 100%;
    border-radius: 50%;
    background-color: #ffffff !important;
    display: flex;
    align-items: center;
    justify-content: center;
}

.profile-img-dropdown,
.profile-dropdown {
    position: relative;
    cursor: pointer;
}

.profile-dropdown .dropdown-menu.user-options,
.profile-img-dropdown .dropdown-menu.image-options {
    position: absolute;
    right: 0;
    left: auto;
    top: 100%;
    white-space: nowrap;
    z-index: 1000;
    background: #fff;
    border: 1px solid rgba(0,0,0,.15);
    border-radius: .25rem;
    box-shadow: 0 4px 6px rgba(0,0,0,0.1);
}

.profile-dropdown .dropdown-menu.user-options {
    margin-top:25px;
    min-width: 180px;
}

.profile-img-dropdown .dropdown-menu.image-options {
    margin-top:25px;
    min-width: 140px;
}

.dropdown-menu {
    display: none;
}

.dropdown-menu.show {
    display: block !important;
}

.dropdown-item {
    display: block;
    width: 100%;
    padding: .25rem 1rem;
    clear: both;
    color: #212529;
    text-decoration: none;
    background-color: transparent;
}

.dropdown-item:hover {
    background-color: #f8f9fa;
}
</style>