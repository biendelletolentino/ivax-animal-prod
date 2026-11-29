<div class="sidebar">
    <div class="logo-container">
        <img src="../../resources/ivax-logo.png" alt="iVAX Logo" class="sidebar-logo">
        <div class="sincerely-yours">S.Y. 2022 – 2026</div>
    </div>
    
    <div class="menu-section">
        <div class="menu-category">Overview</div>
        <a href="admin_dashboard.php" class="menu-item">
            <i class="fa-solid fa-house"></i> Dashboard
        </a>
        <a href="admin_monitor_branch.php" class="menu-item">
            <i class="fa-solid fa-building-user"></i> Monitor Branch
        </a>
    </div>

    <div class="menu-section">
        <div class="menu-category">Management</div>
        <a href="admin_patient_record.php" class="menu-item">
            <i class="fa-solid fa-book-medical"></i> Patient Record
        </a>
        <a href="admin_roles.php" class="menu-item">
            <i class="fa-solid fa-user-tie"></i> Roles
        </a>
    </div>

    <div class="menu-section">
        <div class="menu-category">Activity</div>
        <a href="admin_activity_logs.php" class="menu-item">
            <i class="fa-solid fa-rectangle-list"></i> Activity Logs
        </a>
    </div>
</div>

<!-- Tap-outside-to-close overlay for the mobile off-canvas sidebar -->
<div class="sidebar-backdrop" id="sidebarBackdrop"></div>

<script>
  // active sidebar navigation + mobile off-canvas toggle
  document.addEventListener('DOMContentLoaded', () => {

    const currentUrl = new URL(window.location.href);
    const currentFile = currentUrl.pathname.split('/').pop().split('?')[0];
    const currentPathWithoutQuery = currentUrl.pathname.split('?')[0];

    const menuLinks = document.querySelectorAll('.menu-item');

    menuLinks.forEach(link => {
      const href = link.getAttribute('href');
      const hrefFile = href.split('/').pop().split('?')[0];
      const fullHrefPath = new URL(href, window.location).pathname.split('?')[0];

      if (hrefFile === currentFile || fullHrefPath === currentPathWithoutQuery) {
        link.classList.add('active');
      } else {
        link.classList.remove('active');
      }
    });

    // ── Off-canvas sidebar (mobile/tablet) ──────────────────────────────
    const sidebar  = document.querySelector('.sidebar');
    const backdrop = document.getElementById('sidebarBackdrop');

    function openSidebar() {
      sidebar?.classList.add('show');
      backdrop?.classList.add('show');
      document.body.style.overflow = 'hidden';
    }
    function closeSidebar() {
      sidebar?.classList.remove('show');
      backdrop?.classList.remove('show');
      document.body.style.overflow = '';
    }
    function toggleSidebar() {
      sidebar?.classList.contains('show') ? closeSidebar() : openSidebar();
    }

    // Expose so the header's hamburger button (rendered separately) can call it
    window.ivaxToggleSidebar = toggleSidebar;
    window.ivaxCloseSidebar  = closeSidebar;

    backdrop?.addEventListener('click', closeSidebar);

    // Auto-close after navigating on small screens
    menuLinks.forEach(link => {
      link.addEventListener('click', () => {
        if (window.innerWidth < 992) closeSidebar();
      });
    });

    // If the viewport is resized up to desktop width, make sure the
    // drawer state doesn't linger as "open" with a stale body lock.
    window.addEventListener('resize', () => {
      if (window.innerWidth >= 992) closeSidebar();
    });
  });
</script>

<style>
.logo-container {
    display: flex;
    flex-direction: column;
    justify-content: center;
    align-items: center;
    padding: 15px 0;
}

.logo-container img.sidebar-logo {
    max-height: 60px;
    width: auto;
    margin-bottom: 8px;
}

.logo-container .sincerely-yours {
    font-size: 13px;
    font-weight: 600;
    color: #ffffff;
    letter-spacing: 0.5px;
}

.menu-section {
    margin-top: 15px;
}
</style>