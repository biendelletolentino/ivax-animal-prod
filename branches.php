<?php
// Pull admin-controlled branch status (branch_status table) so deactivated
// branches show as "Temporarily Closed" on the public page.
// Only branches that actually have a row are overridden; the rest keep the
// default defined in the JS data below.
$branch_status_map = []; // [branch name => bool is_active]

try {
    require_once __DIR__ . '/ivax_auth/config/db.php';
    require_once __DIR__ . '/ivax_auth/config/encryption.php';

    $db = getDBConnection();
    $res = $db->query("SELECT branch_name, is_active FROM branch_status");
    while ($res && $row = $res->fetch_assoc()) {
        $name = Encryption::decrypt($row['branch_name']) ?? '';
        if ($name !== '') {
            $branch_status_map[$name] = (bool) $row['is_active'];
        }
    }
} catch (Throwable $e) {
    // Fail open: if the lookup fails, fall back to the defaults in the JS data.
    error_log('branches.php — branch status fetch error: ' . $e->getMessage());
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>iVAX Medical Solutions</title>
  <link rel="icon" type="image/x-icon" href="resources/favicon.ico">

  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
  <link href="https://api.mapbox.com/mapbox-gl-js/v2.15.0/mapbox-gl.css" rel="stylesheet">
  
  <link rel="stylesheet" href="style.css">


</head>
<body>

  <!-- ===== NAVBAR ===== -->
  <nav class="navbar navbar-expand-lg navbar-dark bg-nav sticky-top py-3">
    <div class="container-fluid px-lg-5">
      <!-- <a class="btn btn-login me-auto me-lg-0 order-0" href="login/login.html">Login</a> -->
      <a class="btn btn-login me-auto me-lg-0 order-0" href="ivax_auth/login/Loginpage.php">Login</a>

      <button class="navbar-toggler order-1" type="button"
              data-bs-toggle="collapse" data-bs-target="#navbarNav">
        <span class="navbar-toggler-icon"></span>
      </button>

      <div class="collapse navbar-collapse justify-content-end order-2" id="navbarNav">
        <ul class="navbar-nav gap-lg-4 mt-3 mt-lg-0 text-center text-lg-start">
          <li class="nav-item"><a class="nav-link" href="index.html">Home</a></li>
          <li class="nav-item"><a class="nav-link" href="services.html">Services</a></li>
          <li class="nav-item"><a class="nav-link active" href="branches.php">Branches</a></li>
        </ul>
      </div>
    </div>
  </nav>

  <section id="branches" class="py-5">
    <div class="container" style="max-width: 1100px;">
      <h2 class="text-center text-uppercase fw-bold mb-2" style="color: #002b5e;">OUR BRANCHES</h2>
      <p class="text-center text-secondary mb-4">Find an iVAX Medical Solutions clinic near you.</p>

      <!-- Region Filter Tabs -->
      <div class="text-center mb-4">
  <div class="btn-group" role="group" aria-label="Region filter">
    <button type="button" class="btn btn-outline-primary fw-bold px-4 active" id="filter-all" 
            style="background-color: #008ecc; border-color: #008ecc; color: white;"
            onclick="filterBranches('all')">
      All (<span id="total-count">0</span>)
    </button>
    <button type="button" class="btn btn-outline-primary fw-bold px-4" id="filter-ncr" 
            style="border-color: #008ecc; color: #008ecc;"
            onclick="filterBranches('ncr')">
      NCR (<span id="ncr-count">0</span>)
    </button>
    <button type="button" class="btn btn-outline-primary fw-bold px-4" id="filter-cavite" 
            style="border-color: #008ecc; color: #008ecc;"
            onclick="filterBranches('cavite')">
      Cavite (<span id="cavite-count">0</span>)
    </button>
  </div>
</div>

      <div class="text-center mb-4">
        <button class="btn btn-primary px-4 py-2 fw-bold rounded-pill shadow-sm" style="background-color: #008ecc; border: none;" onclick="locateNearestBranch()">
          <i class="fa-solid fa-location-crosshairs me-2"></i> Find Nearest Branch
        </button>
        <p id="location-status" class="text-muted mt-2 small"></p>
      </div>

      <div id="map" class="mb-5 shadow-sm" style="height: 400px; width: 100%; border-radius: 12px; background-color: #e9ecef; display: flex; align-items: center; justify-content: center; border: 1px solid rgba(0,0,0,0.1);">
        <span class="text-secondary fw-bold" id="map-loading-text"><i class="fa-solid fa-spinner fa-spin me-2"></i>Loading Map...</span>
      </div>

      <!-- NCR Section -->
      <div id="section-ncr">
        <h4 class="fw-bold mb-3 mt-2" style="color: #002b5e;">
          <i class="bi bi-pin-map-fill me-2"></i>National Capital Region (NCR)
        </h4>
        <div class="row g-4 mb-5" id="branch-container-ncr"></div>
      </div>

      <!-- Cavite Section -->
      <div id="section-cavite">
        <h4 class="fw-bold mb-3" style="color: #002b5e;">
          <i class="bi bi-pin-map-fill me-2"></i>Cavite
        </h4>
        <div class="row g-4" id="branch-container-cavite"></div>
      </div>

    </div>
  </section>

  <footer class="bg-footer text-white py-4">
    <div class="container-fluid px-lg-5">
      <div class="row align-items-center text-center text-md-start">
        <div class="col-md-4 mb-3 mb-md-0">
          <div class="footer-logo-text">
            <img src="resources/ivax-logo.png" alt="iVAX Medical Solutions" 
                 class="img-fluid" style="max-height: 100px; width: auto;">
          </div>
        </div>
        <div class="col-md-8 d-flex flex-column flex-md-row justify-content-md-end gap-md-4">
          <p class="m-0 mb-2 mb-md-0 fs-6">
            <i class="fa-solid fa-location-dot me-2"></i>
            413 Diego Cera Ave, Pulang lupa 1, Las Pinas City
          </p>
          <p class="m-0 fs-6">
            <i class="fa-solid fa-envelope me-2"></i>
            support_info@ivaxmedical.solution.com
          </p>
        </div>
      </div>
    </div>
  </footer>

  <?php require_once __DIR__ . '/ivax_auth/config/env.php'; ?>

  <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
  <script src="https://unpkg.com/aos@2.3.1/dist/aos.js"></script>
  <script src="https://api.mapbox.com/mapbox-gl-js/v2.15.0/mapbox-gl.js"></script>

  <script>

    // ===== COMPLETE BRANCH DATA — 19 Branches (NCR + Cavite) =====
    // gallery: array of image paths for the popup slideshow.
    // Add your images to resources/gallery/<branch-id>/ and list them here.
    // Leave gallery as [] if no photos yet — a placeholder will show instead.

    const ncrBranches = [
      {
        id: "las-pinas",
        name: "Las Piñas",
        address: "413 Diego Cera Ave., Pulang Lupa I, Las Piñas City",
        hours: "7:00 AM – 11:00 PM",
        contact: "0906 250 9168 / 0928 272 8589 / (02) 8743-1618",
        facebook: "https://www.facebook.com/profile.php?id=61558287833827",
        gallery: [
          "resources/gallery/las-pinas/1.png",
          "resources/gallery/las-pinas/2.png"
        ],
        lat: 14.4711, lng: 120.9735, manualPin: true, region: "ncr"
      },
      {
        id: "valenzuela",
        name: "Valenzuela",
        address: "0775 Lot D6, Padrigal St., Karuhatan, Valenzuela City",
        hours: "7:00 AM – 11:00 PM",
        contact: "0977 387 3398 / (02) 8740-5849",
        facebook: null,
        gallery: [
          "resources/gallery/valenzuela/1.png",
          "resources/gallery/valenzuela/2.png"
        ],
        lat: 14.6899, lng: 120.9784, manualPin: true, region: "ncr"
      },
      {
        id: "caloocan-south",
        name: "Caloocan South",
        address: "415 A. Mabini St., Poblacion, Caloocan City",
        hours: "7:00 AM – 11:00 PM",
        contact: "0995 478 7983 / (02) 8805-1816",
        facebook: null,
        gallery: [
          "resources/gallery/caloocan-south/1.png",
          "resources/gallery/caloocan-south/2.png"
        ],
        lat: 14.6483, lng: 120.9731, manualPin: true, region: "ncr"
      },
      {
        id: "novaliches",
        name: "Novaliches",
        address: "678 Quirino Highway, Brgy. San Bartolome, Quezon City",
        hours: "7:00 AM – 11:00 PM",
        contact: "0945 588 7935",
        facebook: null,
        gallery: [
          "resources/gallery/novaliches/1.png",
          "resources/gallery/novaliches/2.png"
        ],
        lat: 14.7003, lng: 121.0348, region: "ncr"
      },
      {
        id: "mandaluyong",
        name: "Mandaluyong",
        address: "323 Maysilo Circle, Plainview, Mandaluyong",
        hours: "7:00 AM – 11:00 PM",
        contact: "0956 088 4524",
        facebook: null,
        gallery: [
          "resources/gallery/mandaluyong/1.png",
        ],
        lat: 14.5784, lng: 121.0342, region: "ncr"
      },
      {
        id: "paranaque",
        name: "Parañaque",
        address: "2nd Floor, 1062 P. Dandan cor. Quirino Ave., La Huerta, Parañaque City",
        hours: "7:00 AM – 11:00 PM",
        contact: "0915 628 0776",
        facebook: null,
        gallery: [
          "resources/gallery/paranaque/1.png",
          "resources/gallery/paranaque/2.png"
        ],
        lat: 14.4999, lng: 120.9911, region: "ncr"
      },
      {
        id: "tondo",
        name: "Tondo, Manila",
        address: "572 Pampanga St., Gagalangin, Tondo, Manila",
        hours: "7:00 AM – 11:00 PM",
        contact: "0916 696 8576",
        facebook: null,
        gallery: [
          "resources/gallery/tondo/1.png",
          "resources/gallery/tondo/2.png"
        ],
        lat: 14.6288, lng: 120.9732, manualPin: true, region: "ncr"
      },
      {
        id: "alabang",
        name: "Alabang, Muntinlupa",
        address: "3rd Floor, Madison Galleries, Don Jesus Blvd., Alabang Hills, Muntinlupa City",
        hours: "7:00 AM – 10:00 PM",
        contact: "0906 504 1516",
        facebook: "https://www.facebook.com/profile.php?id=61552084291909",
        gallery: [
          "resources/gallery/alabang/1.png"
        ],
        lat: 14.4344, lng: 121.0418, manualPin: true, region: "ncr",
        closed: true
      },
      {
        id: "better-living",
        name: "Better Living, Parañaque City",
        address: "Doña Soledad Extension, Better Living Subdivision, Parañaque City",
        hours: "7:00 AM – 11:00 PM",
        contact: "0961 309 4784",
        facebook: "https://www.facebook.com/profile.php?id=61568250125375",
        gallery: [
          "resources/gallery/better-living/1.png",
          "resources/gallery/better-living/2.png"
        ],
        lat: 14.4875, lng: 121.0242, manualPin: true, region: "ncr"
      },
      {
        id: "san-miguel-pasig",
        name: "San Miguel, Pasig City",
        address: "Eusebio Avenue, Brgy. San Miguel, Pasig City",
        hours: "7:00 AM – 12:00 MN",
        contact: "0926 056 7158",
        facebook: null,
        gallery: [
          "resources/gallery/san-miguel-pasig/1.png"
        ],
        lat: 14.5715, lng: 121.0992, manualPin: true, region: "ncr"
      },
      {
        id: "catmon-malabon",
        name: "Catmon, Malabon City",
        address: "180 Sanciangco St., Catmon, Malabon City",
        hours: "7:00 AM – 12:00 MN",
        contact: "0926 056 7156",
        facebook: null,
        gallery: [
          "resources/gallery/catmon-malabon/1.png",
          "resources/gallery/catmon-malabon/2.png"
        ],
        lat: 14.6700, lng: 120.9601, manualPin: true, region: "ncr"
      }
    ];

    const caviteBranches = [
      {
        id: "imus",
        name: "Imus City, Cavite",
        address: "Lumina Point Mall G/F, Emilio Aguinaldo Highway cor. Nueno Avenue, Tanzang Luma, Imus City, Cavite",
        hours: "7:00 AM – 11:00 PM",
        contact: "0993 948 1050",
        facebook: null,
        gallery: [
          "resources/gallery/imus/1.png",
          "resources/gallery/imus/2.png"
        ],
        lat: 14.4227, lng: 120.9419, manualPin: true, region: "cavite"
      },
      {
        id: "bacoor-molino",
        name: "Molino Bacoor City, Cavite",
        address: "A&M Bldg., Alfredo Arevalo Compound, cor. Molino Rd., Molino 3, Bacoor City, Cavite",
        hours: "7:00 AM – 11:00 PM",
        contact: "0906 504 1520",
        facebook: null,
        gallery: [
          "resources/gallery/bacoor-molino/1.png",
          "resources/gallery/bacoor-molino/2.png"
        ],
        lat: 14.4062, lng: 120.9777, manualPin: true, region: "cavite"
      },
      {
        id: "bacoor-revilla",
        name: "Revilla Park Bacoor City, Cavite",
        address: "Revilla Business Park, Habay 2, Bacoor City, Cavite",
        hours: "7:00 AM – 11:00 PM",
        contact: "0916 696 8530",
        facebook: "https://www.facebook.com/profile.php?id=61565878755818",
        gallery: [
          "resources/gallery/bacoor-revilla/1.png",
          "resources/gallery/bacoor-revilla/2.png"
        ],
        lat: 14.4410, lng: 120.9475, manualPin: true, region: "cavite"
      },
      {
        id: "noveleta",
        name: "Noveleta, Cavite",
        address: "308 Dr. Jose Salud St., Brgy. Magdiwang, Noveleta, Cavite",
        hours: "7:00 AM – 11:00 PM",
        contact: "0967 075 0390 / 0962 834 2989",
        facebook: null,
        gallery: [
          "resources/gallery/noveleta/1.png",
          "resources/gallery/noveleta/2.png"
        ],
        lat: 14.4287, lng: 120.8815, manualPin: true, region: "cavite"
      },
      {
        id: "naic",
        name: "Naic, Cavite",
        address: "Rosmar Bldg. 2/F, 521 Antero Soriano Highway, Timalan, Naic, Cavite",
        hours: "7:00 AM – 10:00 PM",
        contact: "0977 429 0803 / (046) 890-7290",
        facebook: null,
        gallery: [
          "resources/gallery/naic/1.png",
          "resources/gallery/naic/2.png"
        ],
        lat: 14.3275, lng: 120.7768, manualPin: true, region: "cavite"
      },
      {
        id: "general-trias",
        name: "General Trias City, Cavite",
        address: "0381 Hospital Rd., Pinagtipunan, General Trias City, Cavite",
        hours: "7:00 AM – 11:00 PM",
        contact: "0967 123 9707 / 0962 620 2645",
        facebook: null,
        gallery: [
          "resources/gallery/general-trias/1.png",
          "resources/gallery/general-trias/2.png"
        ],
        lat: 14.3738, lng: 120.8817, manualPin: true, region: "cavite"
      },
      {
        id: "kawit",
        name: "Kawit, Cavite",
        address: "KNJ Bldg., Brgy. San Sebastian, Kawit, Cavite",
        hours: "7:00 AM – 11:00 PM",
        contact: "0927 307 5149 / 0962 645 5904",
        facebook: null,
        gallery: [
          "resources/gallery/kawit/1.png",
          "resources/gallery/kawit/2.png"
        ],
        lat: 14.4175, lng: 120.8990, manualPin: true, region: "cavite"
      },
      {
        id: "mendez-tagaytay",
        name: "Mendez, Tagaytay",
        address: "Cresto Bldg. 2/F, Mendez Junction East, Tagaytay City",
        hours: "7:00 AM – 11:00 PM",
        contact: "0967 123 9711 / 0969 284 1254",
        facebook: null,
        gallery: [
          "resources/gallery/mendez-tagaytay/1.png",
          "resources/gallery/mendez-tagaytay/2.png"
        ],
        lat: 14.0972, lng: 120.9189, manualPin: true, region: "cavite"
      },
      {
        id: "silang",
        name: "Silang, Cavite",
        address: "Carol's Place, CVSU Silang, Cavite",
        hours: "7:00 AM – 10:00 PM",
        contact: "0956 375 4184",
        facebook: "https://www.facebook.com/groups/686287108151133/user/61579075056885/",
        gallery: [
          "resources/gallery/silang/1.png",
          "resources/gallery/silang/2.png"
        ],
        lat: 14.2400, lng: 120.9763, manualPin: true, region: "cavite"
      }
    ];

    const branchData = [...ncrBranches, ...caviteBranches];

    // ===== Apply admin-controlled status from branch_status table =====
    // { "Branch Name": true|false } — only branches with a DB row are present.
    const BRANCH_STATUS = <?= json_encode($branch_status_map, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP | JSON_UNESCAPED_UNICODE) ?>;

    branchData.forEach(branch => {
      branch.openHours = branch.hours; 

      if (Object.prototype.hasOwnProperty.call(BRANCH_STATUS, branch.name)) {
        branch.closed = !BRANCH_STATUS[branch.name]; 
      }

      branch.hours = branch.closed ? 'Temporarily Closed' : branch.openHours;
    });

    document.getElementById('total-count').textContent = branchData.length;
    document.getElementById('ncr-count').textContent = ncrBranches.length;
    document.getElementById('cavite-count').textContent = caviteBranches.length;

    let map;
    let markers = [];
    let userMarker;
    let currentFilter = 'all';

    // 1. Build a single branch card HTML
    function buildCardHTML(branch, index) {
      const delay = (index % 4) * 50;
      const closedBadge = branch.closed
        ? `<span class="badge bg-warning text-dark ms-2" style="font-size:0.7rem;">Temporarily Closed</span>`
        : '';
      const fbLink = branch.facebook
        ? `<div class="d-flex align-items-start gap-2 mb-0 mt-2">
             <i class="fa-brands fa-facebook info-icon mt-1" style="color:#1877F2;"></i>
             <a href="${branch.facebook}" target="_blank" class="info-text text-decoration-none" style="color:#1877F2;">Facebook Page</a>
           </div>`
        : '';

      return `
          <div class="col-md-6" data-region="${branch.region}">
          <div class="card branch-card h-100 p-2${branch.closed ? ' opacity-75' : ''}" id="card-${branch.id}"
               onclick="flyToPin('${branch.id}')" style="cursor:pointer;" title="Click to view on map">
            <div class="card-body">
              <div class="d-flex align-items-start gap-3 mb-3">
                <i class="fa-solid fa-location-dot title-icon mt-1"></i>
                <h5 class="m-0 branch-title">${branch.name}${closedBadge}</h5>
              </div>
              <div class="d-flex align-items-start gap-2 mb-2">
                <i class="fa-solid fa-map-pin info-icon mt-1"></i>
                <span class="info-text">${branch.address}</span>
              </div>
              <div class="d-flex align-items-start gap-2 mb-2">
                <i class="fa-solid fa-clock info-icon mt-1${branch.closed ? ' text-warning' : ''}" ></i>
                <span class="info-text${branch.closed ? ' text-warning fw-semibold' : ''}">${branch.hours}</span>
              </div>
              <div class="d-flex align-items-start gap-2 mb-0">
                <i class="fa-solid fa-phone info-icon mt-1"></i>
                <span class="info-text">${branch.contact}</span>
              </div>
              ${fbLink}
              <div class="mt-3 distance-label fw-bold" id="dist-${branch.id}" style="display:none;"></div>
              <div class="mt-3">
              </div>
            </div>
          </div>
        </div>
      `;
    }

    // 2. Render Branch Cards into their containers
    function renderBranches() {
      const ncrContainer = document.getElementById('branch-container-ncr');
      const caviteContainer = document.getElementById('branch-container-cavite');
      ncrContainer.innerHTML = '';
      caviteContainer.innerHTML = '';

      ncrBranches.forEach((branch, index) => {
        ncrContainer.insertAdjacentHTML('beforeend', buildCardHTML(branch, index));
      });
      caviteBranches.forEach((branch, index) => {
        caviteContainer.insertAdjacentHTML('beforeend', buildCardHTML(branch, index));
      });
    }

    // 3. Filter branches by region
    function filterBranches(region) {
  currentFilter = region;

  // 1. Update button states & styles
  const buttons = {
    all: document.getElementById('filter-all'),
    ncr: document.getElementById('filter-ncr'),
    cavite: document.getElementById('filter-cavite')
  };

  // Reset all buttons to outline state (inactive)
  Object.values(buttons).forEach(btn => {
    btn.classList.remove('active');
    btn.style.backgroundColor = '';
    btn.style.borderColor = '';
    btn.style.color = '';
  });

  // Activate the selected button and apply inline styles
  const activeBtn = buttons[region];
  if (activeBtn) {
    activeBtn.classList.add('active');
    activeBtn.style.backgroundColor = '#008ecc';
    activeBtn.style.borderColor = '#008ecc';
    activeBtn.style.color = 'white';
  }

  // 2. Show/hide sections
  const ncrSection = document.getElementById('section-ncr');
  const caviteSection = document.getElementById('section-cavite');

  ncrSection.style.display = region === 'ncr' ? '' : (region === 'all' ? '' : 'none');
  caviteSection.style.display = region === 'cavite' ? '' : (region === 'all' ? '' : 'none');

  // 3. Update map markers visibility
  if (map && branchData && markers) {
    branchData.forEach((branch, i) => {
      if (markers[i]) {
        const el = markers[i].getElement();
        if (el) {
          el.style.display = (region === 'all' || branch.region === region) ? '' : 'none';
        }
      }
    });
  }
  clearRoute();
}

    // 4. Initialize Mapbox
    async function initMapbox() {
      mapboxgl.accessToken = '<?= htmlspecialchars(env("MAPBOX_API_KEY"), ENT_QUOTES, "UTF-8") ?>';

      const loadingText = document.getElementById('map-loading-text');
      const defaultCenter = [120.9842, 14.5195];

      map = new mapboxgl.Map({
        container: 'map',
        style: 'mapbox://styles/mapbox/streets-v12',
        center: defaultCenter,
        zoom: 8.5
      });
      map.addControl(new mapboxgl.NavigationControl());

      map.on('load', () => {
        loadingText.style.display = 'none';

        branchData.forEach(branch => {
          const popup = new mapboxgl.Popup({ anchor: 'left', offset: [12, 0], maxWidth: '260px' })
            .setHTML(buildPopupHTML(branch));

          // Re-init gallery slider after popup opens (DOM is freshly injected)
          popup.on('open', () => {
            initGallerySlider(branch.id);
          });

          const markerColor = branch.closed ? '#f59e0b' : (branch.region === 'ncr' ? '#008ecc' : '#00a651');

          const marker = new mapboxgl.Marker({ color: markerColor })
            .setLngLat([branch.lng, branch.lat])
            .setPopup(popup)
            .addTo(map);

          markers.push(marker);
        });

  // Directional indicator: line + animated dash from user → nearest branch
  map.addSource('route-line', {
    type: 'geojson',
    data: { type: 'Feature', geometry: { type: 'LineString', coordinates: [] } }
  });
  map.addLayer({
    id: 'route-casing',
    type: 'line',
    source: 'route-line',
    layout: { 'line-join': 'round', 'line-cap': 'round' },
    paint: { 'line-color': '#fff', 'line-width': 5, 'line-opacity': 0.6 }
  });
  map.addLayer({
    id: 'route-fill',
    type: 'line',
    source: 'route-line',
    layout: { 'line-join': 'round', 'line-cap': 'round' },
    paint: {
      'line-color': '#008ecc',
      'line-width': 3,
      'line-dasharray': [0, 2]   
    }
  });
      });
    }


function drawRoute(userLng, userLat, branch) {
  if (!map || !map.getSource('route-line')) return;
  map.getSource('route-line').setData({
    type: 'Feature',
    geometry: {
      type: 'LineString',
      coordinates: [
        [userLng, userLat],
        [branch.lng, branch.lat]
      ]
    }
  });
}
function clearRoute() {
  if (map && map.getSource('route-line')) {
    map.getSource('route-line').setData({
      type: 'Feature', geometry: { type: 'LineString', coordinates: [] }
    });
  }
}

    // ── Build the popup HTML for a branch ──────────────────────────────────
    function buildPopupHTML(branch) {
      const imgs = branch.gallery || [];
      const hasPhotos = imgs.length > 0;

      // Gallery / placeholder section
      let galleryHTML = '';
      if (hasPhotos) {
        const dotsHTML = imgs.length > 1
          ? `<div class="gallery-dots">${imgs.map((_, i) =>
              `<span class="gallery-dot${i === 0 ? ' active' : ''}" onclick="galleryGoTo('${branch.id}',${i})"></span>`
            ).join('')}</div>`
          : '';
        const navsHTML = imgs.length > 1
          ? `<button class="gallery-nav prev" onclick="galleryPrev('${branch.id}')"><i class="fa-solid fa-chevron-left"></i></button>
             <button class="gallery-nav next" onclick="galleryNext('${branch.id}')"><i class="fa-solid fa-chevron-right"></i></button>`
          : '';
        const counterHTML = imgs.length > 1
          ? `<span class="gallery-counter" id="gcounter-${branch.id}">1 / ${imgs.length}</span>`
          : '';

        galleryHTML = `
          <div class="branch-popup-gallery" id="gallery-${branch.id}">
            <img id="gimg-${branch.id}" src="${imgs[0]}" alt="${branch.name} photo 1" loading="lazy">
            ${navsHTML}
            ${dotsHTML}
            ${counterHTML}
          </div>`;
      } else {
        galleryHTML = `
          <div class="branch-popup-gallery">
            <div class="gallery-placeholder">
              <i class="fa-regular fa-image"></i>
              <span>No photos yet</span>
            </div>
          </div>`;
      }

      const hoursHTML = branch.closed
        ? `<div class="popup-closed"><i class="fa-solid fa-circle-exclamation me-1"></i>Temporarily Closed</div>`
        : `<div class="popup-hours"><i class="fa-solid fa-clock me-1"></i>${branch.hours}</div>`;

      return `
        ${galleryHTML}
        <div class="branch-popup-info">
          <div class="popup-name">${branch.name}</div>
          <div class="popup-address">${branch.address}</div>
          ${hoursHTML}
        </div>`;
    }

    // ── Gallery slider state & controls ────────────────────────────────────
    const galleryState = {}; // { branchId: currentIndex }

    function initGallerySlider(branchId) {
      galleryState[branchId] = 0;
    }

    function galleryGoTo(branchId, index) {
      const branch = branchData.find(b => b.id === branchId);
      if (!branch || !branch.gallery.length) return;
      const imgs = branch.gallery;
      index = (index + imgs.length) % imgs.length;
      galleryState[branchId] = index;

      const imgEl = document.getElementById(`gimg-${branchId}`);
      const counterEl = document.getElementById(`gcounter-${branchId}`);
      const dots = document.querySelectorAll(`#gallery-${branchId} .gallery-dot`);

      if (imgEl) {
        imgEl.style.opacity = '0';
        setTimeout(() => {
          imgEl.src = imgs[index];
          imgEl.alt = `${branch.name} photo ${index + 1}`;
          imgEl.style.opacity = '1';
        }, 150);
      }
      if (counterEl) counterEl.textContent = `${index + 1} / ${imgs.length}`;
      dots.forEach((d, i) => d.classList.toggle('active', i === index));
    }

    function galleryPrev(branchId) {
      galleryGoTo(branchId, (galleryState[branchId] || 0) - 1);
    }
    function galleryNext(branchId) {
      galleryGoTo(branchId, (galleryState[branchId] || 0) + 1);
    }

    // 5a. Fly to a branch pin when its card is clicked
    function flyToPin(branchId) {
      const branch = branchData.find(b => b.id === branchId);
      if (!branch || !map) return;

      // Highlight the clicked card
      document.querySelectorAll('.branch-card').forEach(c => c.classList.remove('nearest'));
      document.getElementById(`card-${branch.id}`).classList.add('nearest');

      // Scroll the map into view first, then fly
      const mapEl = document.getElementById('map');
      const mapTop = mapEl.getBoundingClientRect().top + window.scrollY - 80;
      window.scrollTo({ top: mapTop, behavior: 'smooth' });

      // Slight delay so scroll finishes before flyTo kicks in
      setTimeout(() => {
        map.flyTo({ center: [branch.lng, branch.lat], zoom: 15, essential: true });

        // Open the marker popup
        const markerIndex = branchData.indexOf(branch);
        if (markers[markerIndex]) {
          markers[markerIndex].togglePopup();
        }
      }, 800);
    }

    

    // 5. Distance Calculation (Haversine formula)
    function calculateDistance(lat1, lon1, lat2, lon2) {
      const R = 6371;
      const dLat = (lat2 - lat1) * Math.PI / 180;
      const dLon = (lon2 - lon1) * Math.PI / 180;
      const a = Math.sin(dLat / 2) ** 2 +
                Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) * Math.sin(dLon / 2) ** 2;
      return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    }

    // 6. Locate Nearest Branch
    function locateNearestBranch() {
      const statusText = document.getElementById('location-status');

      if (!navigator.geolocation) {
        statusText.innerText = "Geolocation is not supported by your browser.";
        return;
      }
      statusText.innerText = "Locating you...";

      navigator.geolocation.getCurrentPosition((position) => {
        const userLat = position.coords.latitude;
        const userLng = position.coords.longitude;
        statusText.innerText = "Location found! Calculating nearest branch...";

        if (userMarker) userMarker.remove();
        userMarker = new mapboxgl.Marker({ color: '#dc3545' })
          .setLngLat([userLng, userLat])
          .setPopup(new mapboxgl.Popup().setHTML('<div style="text-align: center; margin-top: 5px"><b>You are here</b></div>'))
          .addTo(map);

        // Filter to only open branches
        const openBranches = branchData.filter(b => !b.closed);

        let closestBranch = null;
        let minDistance = Infinity;

        branchData.forEach(branch => {
          const dist = calculateDistance(userLat, userLng, branch.lat, branch.lng);
          const distLabel = document.getElementById(`dist-${branch.id}`);
          if (distLabel) {
            distLabel.innerHTML = `<i class="fa-solid fa-route me-1"></i> ${dist.toFixed(1)} km away`;
            distLabel.style.display = 'inline-block';
          }
          if (!branch.closed && dist < minDistance) {
            minDistance = dist;
            closestBranch = branch;
          }
        });

        document.querySelectorAll('.branch-card').forEach(card => card.classList.remove('nearest'));
        if (closestBranch) {
          document.getElementById(`card-${closestBranch.id}`).classList.add('nearest');

          // Show the correct region section
          filterBranches(closestBranch.region);
          // Also reset filter buttons to "all" visually but keep the region visible
          // Actually show all so they can see all distances
          filterBranches('all');

          map.flyTo({ center: [closestBranch.lng, closestBranch.lat], zoom: 14, essential: true });
          drawRoute(userLng, userLat, closestBranch);
          statusText.innerHTML = `Nearest branch is <b style="color:#008ecc;">${closestBranch.name}</b> (${minDistance.toFixed(1)} km).`;

          const cardElement = document.getElementById(`card-${closestBranch.id}`);
          const y = cardElement.getBoundingClientRect().top + window.scrollY - 100;
          window.scrollTo({ top: y, behavior: 'smooth' });
        }
      }, () => {
        statusText.innerText = "Unable to retrieve your location. Please check your browser permissions.";
      });
    }

    document.addEventListener("DOMContentLoaded", () => {
      renderBranches();
      initMapbox();
    });
  </script>
</body>
</html>