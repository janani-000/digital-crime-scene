/**
 * Digital Crime Scene Investigator (DCSI) - Application Controller
 * Handles state management, UI rendering, multi-agent pipeline triggers, and interactions.
 */

// Application State
const AppState = {
  cases: [],
  activeCaseId: "DCSI-2026-8941",
  activeTab: "dashboard",
  searchQuery: "",
  filters: {
    dashboardSource: "ALL",
    evidenceType: "ALL",
    timelineStatus: "ALL"
  },
  theme: "dark",
  isPipelineRunning: false,
  currentUser: null,
  authToken: null,
  isAuthenticated: false,
  analystsList: []
};

// Initialization
document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  initAuth();
  loadCases();
  setupNavigation();
  setupCaseDropdown();
  setupGlobalSearch();
  setupFilters();
  setupModals();
  setupDropzone();
  setupPipelineExecution();
  setupRootCauseQuery();
  setupReportActions();
  renderAllViews();
});

// Theme Management
function initTheme() {
  const savedTheme = localStorage.getItem("dcsi_theme_mode") || "dark";
  AppState.theme = savedTheme;
  applyTheme(savedTheme);

  const themeBtn = document.getElementById("theme-toggle-btn");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      AppState.theme = AppState.theme === "dark" ? "light" : "dark";
      localStorage.setItem("dcsi_theme_mode", AppState.theme);
      applyTheme(AppState.theme);
      showToast(`Switched to ${AppState.theme === "dark" ? "Forensic Dark" : "High-Contrast Light"} mode`);
    });
  }
}

function applyTheme(theme) {
  const icon = document.getElementById("theme-icon");
  if (theme === "light") {
    document.body.classList.add("light-theme");
    if (icon) icon.setAttribute("data-lucide", "moon");
  } else {
    document.body.classList.remove("light-theme");
    if (icon) icon.setAttribute("data-lucide", "sun");
  }
  refreshLucide();
}

// ==========================================================================
// Authentication & Analyst Session Management
// ==========================================================================

async function initAuth() {
  // Load registered analysts
  try {
    const res = await fetch("/api/auth/users");
    if (res.ok) {
      AppState.analystsList = await res.json();
    } else {
      AppState.analystsList = getStoredUsers();
    }
  } catch (e) {
    AppState.analystsList = getStoredUsers();
  }

  // Check existing session
  const storedSession = getStoredAuthSession();
  if (storedSession && storedSession.user) {
    AppState.currentUser = storedSession.user;
    AppState.authToken = storedSession.token;
    AppState.isAuthenticated = true;
  } else if (AppState.analystsList.length > 0) {
    // Default initial session: Agent Zero
    const defaultUser = AppState.analystsList[0];
    AppState.currentUser = defaultUser;
    AppState.authToken = `dcsi_sec_${defaultUser.id}_initial`;
    AppState.isAuthenticated = true;
    saveStoredAuthSession(AppState.authToken, defaultUser);
  }

  setupAuthEvents();
  updateAuthUI();
}

function setupAuthEvents() {
  // Header Buttons
  document.getElementById("btn-header-signin")?.addEventListener("click", () => openAuthModal("login"));
  document.getElementById("btn-header-signup")?.addEventListener("click", () => openAuthModal("register"));

  // Profile Dropdown Toggle
  const profileBtn = document.getElementById("analyst-profile-btn");
  const profileMenu = document.getElementById("profile-dropdown-menu");
  
  if (profileBtn && profileMenu) {
    profileBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      const isOpen = profileMenu.classList.contains("active");
      if (isOpen) {
        profileMenu.classList.remove("active");
        profileBtn.classList.remove("open");
      } else {
        profileMenu.classList.add("active");
        profileBtn.classList.add("open");
      }
    });

    // Close profile dropdown when clicking outside
    document.addEventListener("click", (e) => {
      if (!profileBtn.contains(e.target) && !profileMenu.contains(e.target)) {
        profileMenu.classList.remove("active");
        profileBtn.classList.remove("open");
      }
    });
  }

  // Profile Dropdown Actions
  document.getElementById("btn-dropdown-new-analyst")?.addEventListener("click", () => {
    profileMenu?.classList.remove("active");
    profileBtn?.classList.remove("open");
    openAuthModal("register");
  });

  document.getElementById("btn-dropdown-logout")?.addEventListener("click", () => {
    profileMenu?.classList.remove("active");
    profileBtn?.classList.remove("open");
    handleLogout();
  });

  // Auth Modal Close & Tabs
  document.getElementById("modal-auth-close-btn")?.addEventListener("click", () => closeAuthModal());
  document.getElementById("tab-btn-login")?.addEventListener("click", () => switchAuthTab("login"));
  document.getElementById("tab-btn-register")?.addEventListener("click", () => switchAuthTab("register"));

  // 1-Click Demo Analyst Chips
  const demoChips = document.querySelectorAll(".demo-chip-btn");
  demoChips.forEach(chip => {
    chip.addEventListener("click", () => {
      const username = chip.getAttribute("data-demo-user");
      const identInput = document.getElementById("input-login-identity");
      const passInput = document.getElementById("input-login-password");
      if (identInput && passInput) {
        identInput.value = username;
        passInput.value = "password123";
        // Auto trigger login for instant testing experience
        handleLoginSubmit(null, username, "password123");
      }
    });
  });

  // Password Visibility Toggle
  const toggleBtns = document.querySelectorAll(".btn-toggle-password");
  toggleBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-target");
      const targetInput = document.getElementById(targetId);
      if (targetInput) {
        const isPassword = targetInput.type === "password";
        targetInput.type = isPassword ? "text" : "password";
        const icon = btn.querySelector("i") || btn.querySelector("svg");
        if (icon) {
          icon.setAttribute("data-lucide", isPassword ? "eye-off" : "eye");
          refreshLucide();
        }
      }
    });
  });

  // Password Strength Live Listener
  const registerPwdInput = document.getElementById("input-register-password");
  if (registerPwdInput) {
    registerPwdInput.addEventListener("input", (e) => {
      updatePasswordStrength(e.target.value);
    });
  }

  // Form Submissions
  const loginForm = document.getElementById("form-auth-login");
  loginForm?.addEventListener("submit", (e) => {
    e.preventDefault();
    handleLoginSubmit(e);
  });

  const registerForm = document.getElementById("form-auth-register");
  registerForm?.addEventListener("submit", (e) => {
    e.preventDefault();
    handleRegisterSubmit(e);
  });
}

function openAuthModal(initialTab = "login", customMessage = null) {
  switchAuthTab(initialTab);
  const errorBoxLogin = document.getElementById("auth-login-error");
  const errorBoxRegister = document.getElementById("auth-register-error");
  if (errorBoxLogin) {
    if (customMessage && initialTab === "login") {
      errorBoxLogin.textContent = customMessage;
      errorBoxLogin.style.display = "flex";
    } else {
      errorBoxLogin.style.display = "none";
    }
  }
  if (errorBoxRegister) errorBoxRegister.style.display = "none";

  openModal("modal-auth");
}

function closeAuthModal() {
  closeModal("modal-auth");
}

function switchAuthTab(tab) {
  const tabLogin = document.getElementById("tab-btn-login");
  const tabRegister = document.getElementById("tab-btn-register");
  const panelLogin = document.getElementById("auth-panel-login");
  const panelRegister = document.getElementById("auth-panel-register");
  const titleText = document.getElementById("auth-modal-title-text");

  if (tab === "login") {
    tabLogin?.classList.add("active");
    tabRegister?.classList.remove("active");
    panelLogin?.classList.add("active");
    panelRegister?.classList.remove("active");
    if (titleText) titleText.textContent = "DCSI SOC Terminal Sign In";
  } else {
    tabLogin?.classList.remove("active");
    tabRegister?.classList.add("active");
    panelLogin?.classList.remove("active");
    panelRegister?.classList.add("active");
    if (titleText) titleText.textContent = "Register Forensic Investigator";
  }
  refreshLucide();
}

async function handleLoginSubmit(event, directUsername = null, directPassword = null) {
  const ident = directUsername || document.getElementById("input-login-identity")?.value.trim();
  const pwd = directPassword || document.getElementById("input-login-password")?.value;
  const errorBox = document.getElementById("auth-login-error");

  if (!ident || !pwd) {
    if (errorBox) {
      errorBox.textContent = "Please provide analyst username/email and password.";
      errorBox.style.display = "flex";
    }
    return;
  }

  let authenticatedUser = null;
  let token = null;

  // Try API Login
  try {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ usernameOrEmail: ident, password: pwd })
    });

    if (res.ok) {
      const data = await res.json();
      authenticatedUser = data.user;
      token = data.token;
    }
  } catch (err) {
    console.log("Backend auth offline, checking local database:", err.message);
  }

  // Fallback to local user DB
  if (!authenticatedUser) {
    const storedUsers = getStoredUsers();
    const cleanIdent = ident.toLowerCase();
    const found = storedUsers.find(u => 
      (u.username && u.username.toLowerCase() === cleanIdent) || 
      (u.email && u.email.toLowerCase() === cleanIdent)
    );

    if (found && (pwd === "password123" || pwd === found.password)) {
      authenticatedUser = {
        id: found.id,
        username: found.username,
        email: found.email,
        fullName: found.fullName,
        role: found.role,
        clearanceLevel: found.clearanceLevel,
        badgeInitials: found.badgeInitials,
        createdAt: found.createdAt,
        lastLogin: new Date().toISOString()
      };
      token = `dcsi_sec_${found.id}_local`;
    }
  }

  if (authenticatedUser && token) {
    AppState.currentUser = authenticatedUser;
    AppState.authToken = token;
    AppState.isAuthenticated = true;
    saveStoredAuthSession(token, authenticatedUser);
    
    closeAuthModal();
    updateAuthUI();
    showToast(`Welcome back, ${authenticatedUser.fullName}. Clearance Verified.`);
  } else {
    if (errorBox) {
      errorBox.textContent = "Authentication Failed: Invalid analyst identifier or clearance password.";
      errorBox.style.display = "flex";
    }
  }
}

async function handleRegisterSubmit(event) {
  const fullName = document.getElementById("input-register-fullname")?.value.trim();
  const username = document.getElementById("input-register-username")?.value.trim().toLowerCase();
  const email = document.getElementById("input-register-email")?.value.trim().toLowerCase();
  const role = document.getElementById("input-register-role")?.value;
  const clearanceLevel = document.getElementById("input-register-clearance")?.value;
  const password = document.getElementById("input-register-password")?.value;
  const confirmPassword = document.getElementById("input-register-confirm-password")?.value;
  const errorBox = document.getElementById("auth-register-error");

  if (!fullName || !username || !email || !password) {
    if (errorBox) {
      errorBox.textContent = "Please fill in all mandatory investigator fields.";
      errorBox.style.display = "flex";
    }
    return;
  }

  if (password.length < 6) {
    if (errorBox) {
      errorBox.textContent = "Password must contain at least 6 characters.";
      errorBox.style.display = "flex";
    }
    return;
  }

  if (password !== confirmPassword) {
    if (errorBox) {
      errorBox.textContent = "Passwords do not match. Please re-enter credentials.";
      errorBox.style.display = "flex";
    }
    return;
  }

  let registeredUser = null;
  let token = null;

  // Try API Registration
  try {
    const res = await fetch("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fullName,
        username,
        email,
        role,
        clearanceLevel,
        password
      })
    });

    if (res.ok) {
      const data = await res.json();
      registeredUser = data.user;
      token = data.token;
    } else {
      const errJson = await res.json();
      if (errorBox) {
        errorBox.textContent = errJson.detail || "Registration failed on server.";
        errorBox.style.display = "flex";
      }
      return;
    }
  } catch (err) {
    console.log("Backend offline, saving user locally:", err.message);
  }

  // Client-side local fallback
  if (!registeredUser) {
    const storedUsers = getStoredUsers();
    if (storedUsers.some(u => u.username.toLowerCase() === username)) {
      if (errorBox) {
        errorBox.textContent = `Analyst username '${username}' is already registered.`;
        errorBox.style.display = "flex";
      }
      return;
    }
    if (storedUsers.some(u => u.email.toLowerCase() === email)) {
      if (errorBox) {
        errorBox.textContent = `Corporate email '${email}' is already registered.`;
        errorBox.style.display = "flex";
      }
      return;
    }

    const parts = fullName.split(" ");
    const badgeInitials = parts.length >= 2 
      ? (parts[0][0] + parts[parts.length - 1][0]).toUpperCase() 
      : fullName.substring(0, 2).toUpperCase();

    const newLocalUser = {
      id: `USR-${String(storedUsers.length + 1).padStart(3, '0')}`,
      username,
      email,
      fullName,
      role,
      clearanceLevel,
      badgeInitials,
      password,
      createdAt: new Date().toISOString(),
      lastLogin: new Date().toISOString()
    };

    storedUsers.push(newLocalUser);
    saveStoredUsers(storedUsers);
    AppState.analystsList = storedUsers;

    registeredUser = newLocalUser;
    token = `dcsi_sec_${newLocalUser.id}_local`;
  }

  AppState.currentUser = registeredUser;
  AppState.authToken = token;
  AppState.isAuthenticated = true;
  saveStoredAuthSession(token, registeredUser);

  closeAuthModal();
  document.getElementById("form-auth-register")?.reset();
  updateAuthUI();
  showToast(`Investigator ${registeredUser.fullName} registered with ${clearanceLevel}.`);
}

function handleLogout() {
  clearStoredAuthSession();
  AppState.currentUser = null;
  AppState.authToken = null;
  AppState.isAuthenticated = false;

  try {
    fetch("/api/auth/logout", { method: "POST" });
  } catch (e) {
    // Ignore offline errors
  }

  updateAuthUI();
  showToast("SOC Terminal Session Terminated. Credentials cleared.");
}

function switchAnalystAccount(userId) {
  const target = AppState.analystsList.find(u => u.id === userId);
  if (!target) return;

  AppState.currentUser = target;
  AppState.authToken = `dcsi_sec_${target.id}_switched`;
  AppState.isAuthenticated = true;
  saveStoredAuthSession(AppState.authToken, target);

  const profileMenu = document.getElementById("profile-dropdown-menu");
  const profileBtn = document.getElementById("analyst-profile-btn");
  profileMenu?.classList.remove("active");
  profileBtn?.classList.remove("open");

  updateAuthUI();
  showToast(`Switched active analyst context to ${target.fullName}`);
}

function updateAuthUI() {
  const loggedOutBox = document.getElementById("auth-header-logged-out");
  const profileWrapper = document.getElementById("auth-profile-wrapper");

  if (!AppState.isAuthenticated || !AppState.currentUser) {
    if (loggedOutBox) loggedOutBox.style.display = "flex";
    if (profileWrapper) profileWrapper.style.display = "none";
    return;
  }

  if (loggedOutBox) loggedOutBox.style.display = "none";
  if (profileWrapper) profileWrapper.style.display = "block";

  const user = AppState.currentUser;

  // Header profile elements
  const avatarBadge = document.getElementById("user-avatar-badge");
  const displayName = document.getElementById("user-display-name");
  const displayRole = document.getElementById("user-display-role");
  const clearancePill = document.getElementById("user-clearance-pill");

  if (avatarBadge) avatarBadge.textContent = user.badgeInitials || "AG";
  if (displayName) displayName.textContent = user.fullName;
  if (displayRole) displayRole.textContent = user.role;

  if (clearancePill) {
    let pillText = "SECRET";
    if (user.clearanceLevel?.includes("TOP SECRET") || user.clearanceLevel?.includes("SCI")) {
      pillText = "SCI";
    } else if (user.clearanceLevel?.includes("RESTRICTED")) {
      pillText = "REST";
    }
    clearancePill.textContent = pillText;
  }

  // Dropdown profile elements
  const dropAvatar = document.getElementById("dropdown-avatar-badge");
  const dropName = document.getElementById("dropdown-user-name");
  const dropEmail = document.getElementById("dropdown-user-email");
  const dropClearance = document.getElementById("dropdown-clearance-text");

  if (dropAvatar) dropAvatar.textContent = user.badgeInitials || "AG";
  if (dropName) dropName.textContent = user.fullName;
  if (dropEmail) dropEmail.textContent = user.email;
  if (dropClearance) dropClearance.textContent = user.clearanceLevel || "Level 3 - SECRET";

  // Render switch roster
  const switchList = document.getElementById("dropdown-analyst-switch-list");
  if (switchList) {
    const list = AppState.analystsList.length > 0 ? AppState.analystsList : getStoredUsers();
    switchList.innerHTML = list.map(u => `
      <div class="dropdown-analyst-item ${u.id === user.id ? 'active-analyst' : ''}" onclick="switchAnalystAccount('${u.id}')">
        <div style="display:flex; align-items:center; gap:0.5rem;">
          <div class="avatar-badge" style="width:26px; height:26px; font-size:0.7rem;">${u.badgeInitials}</div>
          <div>
            <div class="dropdown-analyst-name">${u.fullName}</div>
            <div class="dropdown-analyst-role">${u.role}</div>
          </div>
        </div>
        ${u.id === user.id ? '<i data-lucide="check" style="width:14px; height:14px; color:var(--color-cyber-teal);"></i>' : ''}
      </div>
    `).join("");
  }

  refreshLucide();
}

function requireAuth(actionName = "perform this action") {
  if (!AppState.isAuthenticated || !AppState.currentUser) {
    openAuthModal("login", `Authentication Required: Please sign in as an authorized analyst to ${actionName}.`);
    return false;
  }
  return true;
}

function updatePasswordStrength(pwd) {
  const bar = document.getElementById("register-strength-bar");
  const label = document.getElementById("register-strength-label");
  if (!bar || !label) return;

  if (!pwd || pwd.length === 0) {
    bar.className = "strength-bar-fill";
    label.textContent = "Password strength: Empty";
    label.style.color = "var(--color-dim-gray)";
    return;
  }

  let score = 0;
  if (pwd.length >= 6) score++;
  if (pwd.length >= 10) score++;
  if (/[A-Z]/.test(pwd) && /[0-9]/.test(pwd)) score++;
  if (/[^A-Za-z0-9]/.test(pwd)) score++;

  if (score === 1) {
    bar.className = "strength-bar-fill weak";
    label.textContent = "Password strength: Weak (Standard requirements not met)";
    label.style.color = "var(--color-critical-red)";
  } else if (score === 2) {
    bar.className = "strength-bar-fill medium";
    label.textContent = "Password strength: Moderate";
    label.style.color = "var(--color-warning-amber)";
  } else if (score === 3) {
    bar.className = "strength-bar-fill strong";
    label.textContent = "Password strength: Strong (Forensic clearance compliant)";
    label.style.color = "var(--color-cyber-teal)";
  } else {
    bar.className = "strength-bar-fill military";
    label.textContent = "Password strength: Military-Grade (SCI Approved)";
    label.style.color = "var(--color-success-green)";
  }
}


// Case Management & Storage
async function loadCases() {
  // First load local storage cache
  AppState.cases = getStoredCases();
  if (AppState.cases.length > 0 && !AppState.cases.find(c => c.caseId === AppState.activeCaseId)) {
    AppState.activeCaseId = AppState.cases[0].caseId;
  }

  // Then try to fetch fresh state from FastAPI backend
  try {
    const res = await fetch("/api/cases");
    if (res.ok) {
      const serverCases = await res.json();
      if (serverCases && serverCases.length > 0) {
        AppState.cases = serverCases;
        saveCases(serverCases);
        if (!AppState.cases.find(c => c.caseId === AppState.activeCaseId)) {
          AppState.activeCaseId = AppState.cases[0].caseId;
        }
        renderAllViews();
      }
    }
  } catch (err) {
    console.log("FastAPI backend offline or unavailable, running in client mode:", err.message);
  }
}

function getActiveCase() {
  return AppState.cases.find(c => c.caseId === AppState.activeCaseId) || AppState.cases[0];
}

function updateActiveCase(updatedCase) {
  const idx = AppState.cases.findIndex(c => c.caseId === updatedCase.caseId);
  if (idx !== -1) {
    AppState.cases[idx] = updatedCase;
  } else {
    AppState.cases.push(updatedCase);
  }
  saveCases(AppState.cases);
  renderAllViews();
}

// Navigation & Tab Switching
function setupNavigation() {
  const tabButtons = document.querySelectorAll(".nav-tab-btn");
  tabButtons.forEach(btn => {
    btn.addEventListener("click", () => {
      const targetTab = btn.getAttribute("data-tab");
      switchTab(targetTab);
    });
  });

  const homeLink = document.getElementById("brand-home-link");
  if (homeLink) {
    homeLink.addEventListener("click", (e) => {
      e.preventDefault();
      switchTab("dashboard");
    });
  }

  const exportBtn = document.getElementById("btn-dashboard-export-report");
  if (exportBtn) {
    exportBtn.addEventListener("click", () => switchTab("reports"));
  }
}

function switchTab(tabName) {
  AppState.activeTab = tabName;
  
  // Update Tab Buttons
  document.querySelectorAll(".nav-tab-btn").forEach(btn => {
    const isTarget = btn.getAttribute("data-tab") === tabName;
    btn.classList.toggle("active", isTarget);
    btn.setAttribute("aria-selected", isTarget ? "true" : "false");
  });

  // Update View Panels
  document.querySelectorAll(".view-panel").forEach(panel => {
    panel.classList.toggle("active", panel.id === `view-${tabName}`);
  });

  if (tabName === "rootcause") {
    setTimeout(renderCausalGraph, 100);
  }

  refreshLucide();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

// Case Selector Dropdown
function setupCaseDropdown() {
  const caseSelectBtn = document.getElementById("case-select-btn");
  const caseDropdownMenu = document.getElementById("case-dropdown-menu");
  const createNewCaseBtn = document.getElementById("btn-create-new-case");

  caseSelectBtn?.addEventListener("click", (e) => {
    e.stopPropagation();
    caseDropdownMenu.classList.toggle("active");
    caseSelectBtn.setAttribute("aria-expanded", caseDropdownMenu.classList.contains("active"));
  });

  document.addEventListener("click", (e) => {
    if (!caseSelectBtn?.contains(e.target) && !caseDropdownMenu?.contains(e.target)) {
      caseDropdownMenu?.classList.remove("active");
      caseSelectBtn?.setAttribute("aria-expanded", "false");
    }
  });

  createNewCaseBtn?.addEventListener("click", () => {
    caseDropdownMenu.classList.remove("active");
    openModal("modal-create-case");
  });
}

function renderCaseDropdownOptions() {
  const listContainer = document.getElementById("case-options-list");
  if (!listContainer) return;

  listContainer.innerHTML = AppState.cases.map(c => `
    <div class="case-option ${c.caseId === AppState.activeCaseId ? 'selected' : ''}" data-case-id="${c.caseId}">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:2px;">
        <span class="case-option-id">${escapeHtml(c.caseId)}</span>
        <span class="case-status-badge status-${c.status.toLowerCase().replace(/\s+/g, '-')}">${escapeHtml(c.status)}</span>
      </div>
      <div class="case-option-title">${escapeHtml(c.title)}</div>
    </div>
  `).join("");

  listContainer.querySelectorAll(".case-option").forEach(opt => {
    opt.addEventListener("click", () => {
      const selectedId = opt.getAttribute("data-case-id");
      if (selectedId && selectedId !== AppState.activeCaseId) {
        AppState.activeCaseId = selectedId;
        document.getElementById("case-dropdown-menu").classList.remove("active");
        renderAllViews();
        showToast(`Loaded forensic investigation case ${selectedId}`);
      }
    });
  });
}

// Global Search
function setupGlobalSearch() {
  const searchInput = document.getElementById("global-search-input");
  if (!searchInput) return;

  searchInput.addEventListener("input", (e) => {
    AppState.searchQuery = e.target.value.trim().toLowerCase();
    renderFilteredViews();
  });

  // Global Keyboard Shortcut: Ctrl + K or Cmd + K
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "k") {
      e.preventDefault();
      searchInput.focus();
      searchInput.select();
    }
  });
}

// Filter Bars
function setupFilters() {
  // Dashboard Source Filter
  const dashFilters = document.querySelectorAll("#dashboard-source-filters .filter-chip");
  dashFilters.forEach(chip => {
    chip.addEventListener("click", () => {
      dashFilters.forEach(c => c.classList.remove("active"));
      chip.classList.add("active");
      AppState.filters.dashboardSource = chip.getAttribute("data-source");
      renderDashboardTimeline();
    });
  });

  // Evidence Type Filter
  const evidenceFilters = document.querySelectorAll("#evidence-type-filters .filter-chip");
  evidenceFilters.forEach(chip => {
    chip.addEventListener("click", () => {
      evidenceFilters.forEach(c => c.classList.remove("active"));
      chip.classList.add("active");
      AppState.filters.evidenceType = chip.getAttribute("data-type");
      renderEvidenceGrid();
    });
  });

  // Timeline Severity Filter
  const timelineFilters = document.querySelectorAll("#timeline-severity-filters .filter-chip");
  timelineFilters.forEach(chip => {
    chip.addEventListener("click", () => {
      timelineFilters.forEach(c => c.classList.remove("active"));
      chip.classList.add("active");
      AppState.filters.timelineStatus = chip.getAttribute("data-status");
      renderTimelineSequence();
    });
  });
}

// Modals Handling
function setupModals() {
  // Open Evidence Upload
  document.getElementById("btn-open-upload-modal")?.addEventListener("click", () => {
    if (!requireAuth("upload forensic evidence")) return;
    openModal("modal-upload-evidence");
  });
  document.getElementById("btn-dashboard-add-evidence")?.addEventListener("click", () => {
    if (!requireAuth("upload forensic evidence")) return;
    openModal("modal-upload-evidence");
  });
  
  // Close Modals
  document.getElementById("modal-agent-close-btn")?.addEventListener("click", () => closeModal("modal-agent-pipeline"));
  document.getElementById("modal-upload-close-btn")?.addEventListener("click", () => closeModal("modal-upload-evidence"));
  document.getElementById("btn-cancel-upload")?.addEventListener("click", () => closeModal("modal-upload-evidence"));
  document.getElementById("modal-create-case-close-btn")?.addEventListener("click", () => closeModal("modal-create-case"));
  document.getElementById("btn-cancel-create-case")?.addEventListener("click", () => closeModal("modal-create-case"));
  document.getElementById("btn-pipeline-modal-dismiss")?.addEventListener("click", () => closeModal("modal-agent-pipeline"));

  // Form: Upload Evidence
  const uploadForm = document.getElementById("form-upload-evidence");
  uploadForm?.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!requireAuth("ingest evidence artifact")) return;

    const type = document.getElementById("input-art-type").value;
    const source = document.getElementById("input-art-source").value.trim();
    const rawContent = document.getElementById("input-art-content").value.trim();

    if (!source || !rawContent) return;

    const currentCase = getActiveCase();
    const newArtId = `ART-${currentCase.caseId.split('-')[2] || '9999'}-${String(currentCase.evidenceArtifacts.length + 1).padStart(2, '0')}`;
    
    // Parse immediately with Evidence Agent
    const parser = new DCSI_Agents.EvidenceAgent();
    const parsedEntities = parser.parseRawArtifact(rawContent, source, type);

    const newArtifact = {
      id: newArtId,
      caseId: currentCase.caseId,
      type: type,
      source: source,
      rawContent: rawContent,
      uploadedAt: new Date().toISOString(),
      parsedEntities: parsedEntities
    };

    currentCase.evidenceArtifacts.push(newArtifact);
    currentCase.metrics.totalArtifacts = currentCase.evidenceArtifacts.length;

    updateActiveCase(currentCase);
    closeModal("modal-upload-evidence");
    uploadForm.reset();
    showToast(`Ingested & parsed artifact ${newArtId} via Evidence Agent`);
  });

  // Form: Create Case
  const createCaseForm = document.getElementById("form-create-case");
  createCaseForm?.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!requireAuth("create a new forensic workspace")) return;

    const title = document.getElementById("input-case-title").value.trim();
    const threatActor = document.getElementById("input-case-threat").value.trim();
    const targetSystem = document.getElementById("input-case-target").value.trim();
    const summary = document.getElementById("input-case-summary").value.trim();

    const randomNum = Math.floor(1000 + Math.random() * 9000);
    const newCaseId = `DCSI-2026-${randomNum}`;
    const analystLabel = AppState.currentUser 
      ? `${AppState.currentUser.fullName} (${AppState.currentUser.role})`
      : "Agent Zero (Lead SOC Forensic Specialist)";

    const newCase = {
      caseId: newCaseId,
      title: title,
      summary: summary,
      classification: "ACTIVE INVESTIGATION",
      status: "In Progress",
      threatActor: threatActor,
      targetSystem: targetSystem,
      createdAt: new Date().toISOString(),
      leadAnalyst: analystLabel,
      confidenceScore: 50,
      metrics: {
        totalArtifacts: 0,
        reconstructedEvents: 0,
        detectedAnomalies: 0
      },
      evidenceArtifacts: [],
      timelineEvents: [],
      contradictionRecords: [],
      rootCauseDiagnosis: {
        id: `RCD-${newCaseId}`,
        caseId: newCaseId,
        primaryTrigger: "Investigation initiated. Ingest raw evidence and execute agent pipeline.",
        likelyChainOfEvents: [],
        mitigationRecommendation: "Awaiting multi-agent causal synthesis."
      }
    };

    AppState.cases.unshift(newCase);
    AppState.activeCaseId = newCaseId;
    saveCases(AppState.cases);
    closeModal("modal-create-case");
    createCaseForm.reset();
    renderAllViews();
    showToast(`Created new forensic workspace ${newCaseId}`);
  });

  // Add Manual Event
  document.getElementById("btn-add-manual-event")?.addEventListener("click", () => {
    if (!requireAuth("record manual timeline event")) return;

    const currentCase = getActiveCase();
    const action = prompt("Enter event action description:", "Adversary accessed secondary credential vault");
    if (!action) return;
    const actor = prompt("Enter actor (e.g. root, adversary, postgres):", AppState.currentUser ? AppState.currentUser.username : "deploy-admin");
    const target = prompt("Enter targeted resource/system:", "vault-cluster-01");

    const newEvt = {
      id: `EVT-${currentCase.caseId.split('-')[2] || '9999'}-${String(currentCase.timelineEvents.length + 1).padStart(2, '0')}`,
      caseId: currentCase.caseId,
      timestamp: new Date().toISOString(),
      actor: actor || "Unknown Actor",
      action: action,
      target: target || "Target Resource",
      status: "warning",
      confidenceScore: 0.90,
      sourceType: "System Logs",
      evidenceIds: currentCase.evidenceArtifacts.length > 0 ? [currentCase.evidenceArtifacts[0].id] : []
    };

    currentCase.timelineEvents.push(newEvt);
    currentCase.metrics.reconstructedEvents = currentCase.timelineEvents.length;
    updateActiveCase(currentCase);
    showToast(`Added timeline event ${newEvt.id}`);
  });
}

function openModal(modalId) {
  const modal = document.getElementById(modalId);
  if (modal) {
    modal.classList.add("active");
    refreshLucide();
  }
}

function closeModal(modalId) {
  const modal = document.getElementById(modalId);
  if (modal) {
    modal.classList.remove("active");
  }
}

// Drag & Drop Handling
function setupDropzone() {
  const dropzone = document.getElementById("evidence-dropzone");
  const fileInput = document.getElementById("dropzone-file-input");

  if (!dropzone || !fileInput) return;

  dropzone.addEventListener("click", () => {
    if (!requireAuth("ingest evidence files")) return;
    fileInput.click();
  });

  ['dragenter', 'dragover'].forEach(eventName => {
    dropzone.addEventListener(eventName, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropzone.classList.add('dragover');
    });
  });

  ['dragleave', 'drop'].forEach(eventName => {
    dropzone.addEventListener(eventName, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropzone.classList.remove('dragover');
    });
  });

  dropzone.addEventListener('drop', (e) => {
    const files = e.dataTransfer.files;
    if (files.length > 0) {
      if (!requireAuth("ingest dropped evidence files")) return;
      handleUploadedFiles(files);
    }
  });

  fileInput.addEventListener('change', (e) => {
    const files = e.target.files;
    if (files.length > 0) {
      if (!requireAuth("ingest evidence files")) return;
      handleUploadedFiles(files);
    }
  });
}

async function handleUploadedFiles(files) {
  const currentCase = getActiveCase();
  const parser = new DCSI_Agents.EvidenceAgent();

  for (let i = 0; i < files.length; i++) {
    const file = files[i];
    const textContent = await readFileContent(file);
    const type = inferFileType(file.name);
    const artId = `ART-${currentCase.caseId.split('-')[2] || '9999'}-${String(currentCase.evidenceArtifacts.length + 1).padStart(2, '0')}`;
    const parsedEntities = parser.parseRawArtifact(textContent, file.name, type);

    currentCase.evidenceArtifacts.push({
      id: artId,
      caseId: currentCase.caseId,
      type: type,
      source: file.name,
      rawContent: textContent,
      uploadedAt: new Date().toISOString(),
      parsedEntities: parsedEntities
    });
  }

  currentCase.metrics.totalArtifacts = currentCase.evidenceArtifacts.length;
  updateActiveCase(currentCase);
  showToast(`Successfully ingested ${files.length} file(s) into Evidence Locker`);
}

function readFileContent(file) {
  return new Promise((resolve) => {
    if (file.type.startsWith('image/')) {
      resolve(`[OCR PARSE SIMULATION: Ingested ${file.name}]\nDetected Timestamp: ${new Date().toISOString()}\nExtracted Alert: Anomalous process activity identified in screenshot capture.\nActor IP: 198.51.100.${Math.floor(10 + Math.random() * 80)}`);
      return;
    }
    const reader = new FileReader();
    reader.onload = (e) => resolve(e.target.result || "Empty file content.");
    reader.onerror = () => resolve(`Error reading file: ${file.name}`);
    reader.readAsText(file);
  });
}

function inferFileType(fileName) {
  const lower = fileName.toLowerCase();
  if (lower.endsWith('.png') || lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'screenshot';
  if (lower.endsWith('.eml')) return 'email';
  if (lower.endsWith('.diff') || lower.endsWith('.patch')) return 'file_diff';
  if (lower.includes('okta') || lower.includes('browser') || lower.includes('audit')) return 'browser_history';
  return 'log';
}

// Multi-Agent Pipeline Execution Trigger
function setupPipelineExecution() {
  const executeBtn = document.getElementById("btn-execute-pipeline");
  const parseAllBtn = document.getElementById("btn-parse-all-evidence");
  const anomalyScanBtn = document.getElementById("btn-run-anomaly-scan");
  const recomputeRcBtn = document.getElementById("btn-recompute-rootcause");

  executeBtn?.addEventListener("click", () => runMultiAgentPipeline());
  parseAllBtn?.addEventListener("click", () => runMultiAgentPipeline());
  anomalyScanBtn?.addEventListener("click", () => runMultiAgentPipeline());
  recomputeRcBtn?.addEventListener("click", () => runMultiAgentPipeline());
}

async function runMultiAgentPipeline() {
  if (!requireAuth("execute multi-agent investigation pipeline")) return;
  if (AppState.isPipelineRunning) return;
  AppState.isPipelineRunning = true;

  const currentCase = getActiveCase();
  openModal("modal-agent-pipeline");

  // Reset Modal UI
  const stream = document.getElementById("agent-console-stream");
  const progressBar = document.getElementById("pipeline-modal-progress-bar");
  const percentText = document.getElementById("pipeline-modal-percent");
  const stageTitle = document.getElementById("pipeline-modal-stage-title");
  const dismissBtn = document.getElementById("btn-pipeline-modal-dismiss");

  if (stream) stream.innerHTML = "";
  if (dismissBtn) dismissBtn.style.display = "none";
  if (progressBar) progressBar.style.width = "0%";
  if (percentText) percentText.textContent = "0%";

  for (let i = 0; i < 4; i++) {
    const statusEl = document.getElementById(`modal-agent-status-${i}`);
    if (statusEl) {
      statusEl.textContent = "WAITING";
      statusEl.style.color = "var(--color-dim-gray)";
    }
    const stepEl = document.getElementById(`agent-step-${i}`);
    if (stepEl) stepEl.className = "agent-node";
  }

  appendConsoleLog("SYSTEM", "Initializing multi-agent investigation pipeline orchestration...");

  try {
    const updatedCase = await DCSI_Agents.MultiAgentPipeline.executeFullPipeline(currentCase, (prog) => {
      if (prog.agentIndex !== undefined) {
        const pct = Math.round(((prog.agentIndex + 1) / 4) * 100);
        if (progressBar) progressBar.style.width = `${pct}%`;
        if (percentText) percentText.textContent = `${pct}%`;
        if (stageTitle) stageTitle.textContent = `Stage ${prog.agentIndex + 1}/4: ${prog.agentName} Active`;

        const statusEl = document.getElementById(`modal-agent-status-${prog.agentIndex}`);
        const stepEl = document.getElementById(`agent-step-${prog.agentIndex}`);

        if (prog.status === "RUNNING") {
          if (statusEl) {
            statusEl.textContent = "RUNNING";
            statusEl.style.color = "var(--color-cyber-teal)";
          }
          if (stepEl) stepEl.className = "agent-node running";
        } else if (prog.status === "SUCCESS") {
          if (statusEl) {
            statusEl.textContent = "VERIFIED";
            statusEl.style.color = "var(--color-success-green)";
          }
          if (stepEl) stepEl.className = "agent-node complete";
        }
      }

      if (prog.message) {
        appendConsoleLog(prog.agentName || "AGENT", prog.message);
      }
    });

    updateActiveCase(updatedCase);
    if (dismissBtn) dismissBtn.style.display = "inline-flex";
    appendConsoleLog("COMPLETE", "Investigation pipeline completed. Evidence synthesized and saved to Case Workspace.");
    showToast("Multi-Agent Investigation Pipeline completed successfully!");

  } catch (err) {
    console.error("Pipeline execution error", err);
    appendConsoleLog("ERROR", `Pipeline execution encountered failure: ${err.message}`);
  } finally {
    AppState.isPipelineRunning = false;
  }
}

function appendConsoleLog(agent, msg) {
  const stream = document.getElementById("agent-console-stream");
  if (!stream) return;

  const now = new Date().toISOString().substring(11, 19);
  const line = document.createElement("div");
  line.className = "log-line";
  line.innerHTML = `
    <span class="log-time">[${now}]</span>
    <span class="log-agent">${escapeHtml(agent)}:</span>
    <span class="log-msg">${escapeHtml(msg)}</span>
  `;
  stream.appendChild(line);
  stream.scrollTop = stream.scrollHeight;
}

// "Ask Root-Cause Agent" Interactive Q&A
function setupRootCauseQuery() {
  const askInput = document.getElementById("ask-agent-input");
  const askBtn = document.getElementById("btn-ask-agent");
  const responseBox = document.getElementById("ask-agent-response-box");

    async function handleQuery() {
    const q = askInput.value.trim();
    if (!q) return;

    const currentCase = getActiveCase();
    responseBox.style.display = "block";
    responseBox.innerHTML = `<div style="color:var(--color-cyber-teal);"><i data-lucide="loader" style="width:14px; height:14px; display:inline-block; animation:spin 1s linear infinite;"></i> Root-Cause Agent analyzing causal dependencies...</div>`;
    refreshLucide();

    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(currentCase.caseId)}/query`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: q })
      });
      if (res.ok) {
        const data = await res.json();
        responseBox.innerHTML = `
          <div style="color:var(--color-cyber-teal); font-weight:700; margin-bottom:0.3rem;">Forensic Causal Finding (${data.agentName}):</div>
          <div style="color:var(--color-evidence-white); line-height:1.5;">${escapeHtml(data.response)}</div>
          <div class="mono-micro" style="color:var(--color-dim-gray); margin-top:0.4rem;">Certainty: ${data.confidenceScore}% | References: ${data.evidenceReferences.join(', ')}</div>
        `;
        refreshLucide();
        return;
      }
    } catch (e) {
      // Fallback to local logic if backend endpoint is unreachable
    }

    setTimeout(() => {
      let answer = "";
      const qLower = q.toLowerCase();

      if (qLower.includes("sudo") || qLower.includes("root") || qLower.includes("privilege")) {
        answer = `<strong>Root-Cause Agent Deduction:</strong> The adversary gained root elevation by exploiting a passwordless <code>/etc/sudoers</code> policy without requiring hardware MFA challenge, originating immediately from compromised credential ingress.`;
      } else if (qLower.includes("exfil") || qLower.includes("data") || qLower.includes("database")) {
        answer = `<strong>Root-Cause Agent Deduction:</strong> Data exfiltration was executed by piping PostgreSQL <code>COPY (SELECT...)</code> directly through <code>gzip | nc</code> to external IP <code>198.51.100.44:9999</code>, transferring ~4.82 GB in 32 seconds.`;
      } else if (qLower.includes("persist") || qLower.includes("beacon") || qLower.includes("cron")) {
        answer = `<strong>Root-Cause Agent Deduction:</strong> Persistence was established by injecting a secondary curl-based beacon into <code>/etc/crontab</code> executing every 10 minutes to retrieve remote C2 instructions.`;
      } else if (qLower.includes("ip") || qLower.includes("actor") || qLower.includes("location")) {
        answer = `<strong>Root-Cause Agent Deduction:</strong> Primary intrusion originated from <code>198.51.100.44</code> (Netherlands ShadowHost ASN). Contradiction analysis verified velocity impossibility against concurrent legitimate Okta SSO in California.`;
      } else {
        answer = `<strong>Root-Cause Agent Deduction:</strong> Based on the linear event chain and anomaly records, the primary trigger was <em>${escapeHtml(currentCase.rootCauseDiagnosis.primaryTrigger)}</em>. Causal certainty is rated at <strong>${currentCase.confidenceScore}%</strong>.`;
      }

      responseBox.innerHTML = `
        <div style="color:var(--color-cyber-teal); font-weight:700; margin-bottom:0.3rem;">Forensic Causal Finding:</div>
        <div style="color:var(--color-evidence-white); line-height:1.5;">${answer}</div>
      `;
      refreshLucide();
    }, 350);
  }

  askBtn?.addEventListener("click", handleQuery);
  askInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") handleQuery();
  });
}

// Report & Export Actions
function setupReportActions() {
  document.getElementById("btn-print-report")?.addEventListener("click", () => {
    switchTab("reports");
    setTimeout(() => window.print(), 200);
  });

  document.getElementById("btn-export-json")?.addEventListener("click", () => {
    const currentCase = getActiveCase();
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(currentCase, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute("download", `${currentCase.caseId}_Forensic_Report.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    showToast("Downloaded official forensic JSON dataset");
  });

  document.getElementById("btn-copy-markdown")?.addEventListener("click", () => {
    const currentCase = getActiveCase();
    const md = generateMarkdownReport(currentCase);
    navigator.clipboard.writeText(md).then(() => {
      showToast("Copied Markdown Incident Report to clipboard");
    });
  });
}

function generateMarkdownReport(c) {
  return `# DIGITAL CRIME SCENE INVESTIGATOR (DCSI)
## Official Forensic Incident Disclosure Report: ${c.caseId}

**Title:** ${c.title}  
**Classification:** ${c.classification}  
**Investigation Status:** ${c.status}  
**Lead Specialist:** ${c.leadAnalyst}  
**Confidence Score:** ${c.confidenceScore}%  

---

### 1. Executive Incident Summary
${c.summary}

### 2. Primary Root Cause Trigger
> ${c.rootCauseDiagnosis?.primaryTrigger || "N/A"}

### 3. Synthesized Timeline Events
${c.timelineEvents.map(e => `- **[${e.timestamp}]** ${e.actor} ➔ ${e.action} (Target: \`${e.target}\`) [${e.status.toUpperCase()}]`).join('\n')}

### 4. Identified Anomalies & Contradictions
${c.contradictionRecords.map(r => `- **[${r.severity.toUpperCase()}]** ${r.description}\n  *Agent Note:* ${r.agentNotes}`).join('\n\n')}

### 5. Forensic Mitigation Mandates
${c.rootCauseDiagnosis?.mitigationRecommendation || "N/A"}
`;
}

// ==========================================================================
// RENDERERS
// ==========================================================================

function renderAllViews() {
  renderHeaderAndBanner();
  renderCaseDropdownOptions();
  renderDashboard();
  renderEvidenceGrid();
  renderTimelineSequence();
  renderAnomalies();
  renderRootCauseView();
  renderReportSheet();
  refreshLucide();
}

function renderFilteredViews() {
  renderDashboardTimeline();
  renderEvidenceGrid();
  renderTimelineSequence();
  refreshLucide();
}

function renderHeaderAndBanner() {
  const c = getActiveCase();
  
  // Header Elements
  const headerCaseId = document.getElementById("header-active-case-id");
  const headerStatusBadge = document.getElementById("header-case-status-badge");
  if (headerCaseId) headerCaseId.textContent = c.caseId;
  if (headerStatusBadge) {
    headerStatusBadge.textContent = c.status.toUpperCase();
    headerStatusBadge.className = `case-status-badge status-${c.status.toLowerCase().replace(/\s+/g, '-')}`;
  }

  // Banner Elements
  const bannerCaseId = document.getElementById("banner-case-id");
  const bannerStatusBadge = document.getElementById("banner-status-badge");
  const bannerThreat = document.getElementById("banner-threat-actor");
  const bannerTitle = document.getElementById("banner-title");
  const bannerSummary = document.getElementById("banner-summary");

  if (bannerCaseId) bannerCaseId.textContent = c.caseId;
  if (bannerStatusBadge) {
    bannerStatusBadge.textContent = c.classification || c.status.toUpperCase();
    bannerStatusBadge.className = `case-status-badge status-${c.status.toLowerCase().replace(/\s+/g, '-')}`;
  }
  if (bannerThreat) {
    bannerThreat.innerHTML = `<i data-lucide="shield-alert" style="width:13px; height:13px; display:inline; vertical-align:middle;"></i> ${escapeHtml(c.threatActor || "Unknown Adversary")}`;
  }
  if (bannerTitle) bannerTitle.textContent = c.title;
  if (bannerSummary) bannerSummary.textContent = c.summary;

  // Nav Badges
  const badgeEv = document.getElementById("badge-evidence-count");
  const badgeTl = document.getElementById("badge-timeline-count");
  const badgeAn = document.getElementById("badge-anomalies-count");

  if (badgeEv) badgeEv.textContent = c.evidenceArtifacts.length;
  if (badgeTl) badgeTl.textContent = c.timelineEvents.length;
  if (badgeAn) badgeAn.textContent = c.contradictionRecords.length;
}

function renderDashboard() {
  const c = getActiveCase();

  // Metrics Cards
  const metricArtifacts = document.getElementById("metric-total-artifacts");
  const metricEvents = document.getElementById("metric-reconstructed-events");
  const metricAnomalies = document.getElementById("metric-detected-anomalies");
  const metricConfidence = document.getElementById("metric-confidence-score");

  if (metricArtifacts) metricArtifacts.textContent = c.evidenceArtifacts.length;
  if (metricEvents) metricEvents.textContent = c.timelineEvents.length;
  if (metricAnomalies) metricAnomalies.textContent = c.contradictionRecords.length;
  if (metricConfidence) metricConfidence.textContent = `${c.confidenceScore}%`;

  const contradictionBadge = document.getElementById("dashboard-contradiction-badge");
  if (contradictionBadge) {
    contradictionBadge.textContent = `${c.contradictionRecords.length} ACTIVE`;
  }

  renderDashboardTimeline();
  renderDashboardContradictions();
}

function renderDashboardTimeline() {
  const c = getActiveCase();
  const container = document.getElementById("dashboard-gantt-stream");
  if (!container) return;

  let events = c.timelineEvents;

  // Apply Source Filter
  if (AppState.filters.dashboardSource !== "ALL") {
    events = events.filter(e => e.sourceType === AppState.filters.dashboardSource);
  }

  // Apply Search Query
  if (AppState.searchQuery) {
    events = events.filter(e => 
      e.action.toLowerCase().includes(AppState.searchQuery) ||
      e.actor.toLowerCase().includes(AppState.searchQuery) ||
      e.target.toLowerCase().includes(AppState.searchQuery) ||
      e.timestamp.toLowerCase().includes(AppState.searchQuery)
    );
  }

  if (events.length === 0) {
    container.innerHTML = `<div style="text-align:center; padding:2rem; color:var(--color-dim-gray);">No timeline events match the current filter.</div>`;
    return;
  }

  container.innerHTML = events.map(evt => {
    const timeStr = evt.timestamp ? evt.timestamp.substring(11, 19) + " UTC" : "N/A";
    return `
      <div class="gantt-event-row" data-event-id="${evt.id}">
        <div class="gantt-severity-bar status-${evt.status}"></div>
        <div class="gantt-time-col">
          <span class="gantt-time">${escapeHtml(timeStr)}</span>
          <span class="gantt-source-tag">${escapeHtml(evt.sourceType || "System")}</span>
        </div>
        <div class="gantt-content-col">
          <div class="gantt-action-title">${escapeHtml(evt.action)}</div>
          <div class="gantt-actor-target">
            <span style="color:var(--color-cyber-teal);">${escapeHtml(evt.actor)}</span>
            <span style="color:var(--color-dim-gray);"> ➔ </span>
            <span style="color:var(--color-evidence-white);">${escapeHtml(evt.target)}</span>
          </div>
          ${evt.evidenceIds && evt.evidenceIds.length > 0 ? `
            <div class="gantt-evidence-link">
              <i data-lucide="link" style="width:12px; height:12px;"></i>
              <span>Linked to: ${evt.evidenceIds.join(", ")}</span>
            </div>
          ` : ''}
        </div>
      </div>
    `;
  }).join("");
}

function renderDashboardContradictions() {
  const c = getActiveCase();
  const container = document.getElementById("dashboard-contradiction-feed");
  if (!container) return;

  if (c.contradictionRecords.length === 0) {
    container.innerHTML = `<div style="text-align:center; padding:2rem; color:var(--color-dim-gray);">No active contradictions detected.</div>`;
    return;
  }

  container.innerHTML = c.contradictionRecords.map(ctr => `
    <div class="anomaly-alert-card severity-${ctr.severity}">
      <div class="anomaly-card-top">
        <span class="anomaly-severity-badge badge-${ctr.severity}">${escapeHtml(ctr.severity)} SEVERITY</span>
        <span class="mono-micro" style="color:var(--color-dim-gray);">${escapeHtml(ctr.id)}</span>
      </div>
      <div class="anomaly-description">${escapeHtml(ctr.description)}</div>
      <div class="anomaly-agent-note">
        <strong>Contradiction Agent:</strong> ${escapeHtml(ctr.agentNotes)}
      </div>
    </div>
  `).join("");
}

function renderEvidenceGrid() {
  const c = getActiveCase();
  const grid = document.getElementById("evidence-cards-grid");
  if (!grid) return;

  // Update filter counters
  const countAll = document.getElementById("count-type-all");
  const countLog = document.getElementById("count-type-log");
  const countScreenshot = document.getElementById("count-type-screenshot");
  const countDiff = document.getElementById("count-type-file_diff");
  const countBrowser = document.getElementById("count-type-browser");
  const countEmail = document.getElementById("count-type-email");

  if (countAll) countAll.textContent = c.evidenceArtifacts.length;
  if (countLog) countLog.textContent = c.evidenceArtifacts.filter(a => a.type === 'log').length;
  if (countScreenshot) countScreenshot.textContent = c.evidenceArtifacts.filter(a => a.type === 'screenshot').length;
  if (countDiff) countDiff.textContent = c.evidenceArtifacts.filter(a => a.type === 'file_diff').length;
  if (countBrowser) countBrowser.textContent = c.evidenceArtifacts.filter(a => a.type === 'browser_history').length;
  if (countEmail) countEmail.textContent = c.evidenceArtifacts.filter(a => a.type === 'email').length;

  let artifacts = c.evidenceArtifacts;

  // Filter by Type
  if (AppState.filters.evidenceType !== "ALL") {
    artifacts = artifacts.filter(a => a.type === AppState.filters.evidenceType);
  }

  // Global Search Filter
  if (AppState.searchQuery) {
    artifacts = artifacts.filter(a => 
      a.source.toLowerCase().includes(AppState.searchQuery) ||
      a.rawContent.toLowerCase().includes(AppState.searchQuery) ||
      a.id.toLowerCase().includes(AppState.searchQuery) ||
      (a.parsedEntities?.ipAddresses || []).some(ip => ip.toLowerCase().includes(AppState.searchQuery)) ||
      (a.parsedEntities?.users || []).some(u => u.toLowerCase().includes(AppState.searchQuery))
    );
  }

  if (artifacts.length === 0) {
    grid.innerHTML = `<div style="grid-column: 1 / -1; text-align:center; padding:3rem; color:var(--color-dim-gray);">No forensic artifacts match the current filter criteria.</div>`;
    return;
  }

  grid.innerHTML = artifacts.map(art => {
    const ips = art.parsedEntities?.ipAddresses || [];
    const users = art.parsedEntities?.users || [];
    const events = art.parsedEntities?.systemEvents || [];

    return `
      <div class="artifact-card" data-art-id="${art.id}">
        <div>
          <div class="artifact-card-top">
            <span class="artifact-type-pill">${escapeHtml(art.type.replace('_', ' '))}</span>
            <span class="artifact-id">${escapeHtml(art.id)}</span>
          </div>
          <div class="artifact-source" title="${escapeHtml(art.source)}">
            <i data-lucide="file-code" style="width:14px; height:14px; display:inline; vertical-align:middle; color:var(--color-cyber-teal);"></i>
            ${escapeHtml(art.source)}
          </div>
          <div class="artifact-raw-preview">${escapeHtml(art.rawContent)}</div>
          
          <!-- Extracted Entities -->
          <div class="entity-tags-row">
            ${ips.slice(0, 3).map(ip => `<span class="entity-tag ip"><i data-lucide="globe" style="width:10px; height:10px; display:inline;"></i> ${escapeHtml(ip)}</span>`).join("")}
            ${users.slice(0, 3).map(u => `<span class="entity-tag user"><i data-lucide="user" style="width:10px; height:10px; display:inline;"></i> ${escapeHtml(u)}</span>`).join("")}
            ${events.slice(0, 2).map(ev => `<span class="entity-tag event"><i data-lucide="shield" style="width:10px; height:10px; display:inline;"></i> ${escapeHtml(ev)}</span>`).join("")}
          </div>
        </div>

        <div style="display:flex; justify-content:space-between; align-items:center; border-top:1px solid rgba(51,65,85,0.6); padding-top:0.75rem; margin-top:0.5rem;">
          <span class="mono-micro" style="color:var(--color-dim-gray);">Ingested: ${escapeHtml(art.uploadedAt.substring(11, 19))} UTC</span>
          <button class="btn-secondary" style="padding:0.25rem 0.5rem; font-size:0.72rem;" onclick="inspectArtifact('${art.id}')">
            <i data-lucide="eye" style="width:12px; height:12px;"></i> Inspect
          </button>
        </div>
      </div>
    `;
  }).join("");
}

window.inspectArtifact = function(artId) {
  const currentCase = getActiveCase();
  const art = currentCase.evidenceArtifacts.find(a => a.id === artId);
  if (!art) return;

  alert(`FORENSIC ARTIFACT INSPECTION: [${art.id}]\n\nSource: ${art.source}\nType: ${art.type}\nIngested: ${art.uploadedAt}\n\nRAW CONTENT:\n${art.rawContent}\n\nPARSED ENTITIES:\nIPs: ${(art.parsedEntities?.ipAddresses || []).join(", ") || "None"}\nUsers: ${(art.parsedEntities?.users || []).join(", ") || "None"}\nSystem Events: ${(art.parsedEntities?.systemEvents || []).join(", ") || "None"}`);
};

function renderTimelineSequence() {
  const c = getActiveCase();
  const list = document.getElementById("full-timeline-list");
  if (!list) return;

  let events = c.timelineEvents;

  // Status Filter
  if (AppState.filters.timelineStatus !== "ALL") {
    events = events.filter(e => e.status === AppState.filters.timelineStatus);
  }

  // Search Filter
  if (AppState.searchQuery) {
    events = events.filter(e => 
      e.action.toLowerCase().includes(AppState.searchQuery) ||
      e.actor.toLowerCase().includes(AppState.searchQuery) ||
      e.target.toLowerCase().includes(AppState.searchQuery)
    );
  }

  if (events.length === 0) {
    list.innerHTML = `<div style="text-align:center; padding:3rem; color:var(--color-dim-gray);">No timeline events match the filter.</div>`;
    return;
  }

  list.innerHTML = events.map(evt => {
    return `
      <div class="timeline-node-card">
        <div class="node-dot status-${evt.status}"></div>
        <div class="node-top-row">
          <div style="display:flex; align-items:center; gap:0.5rem;">
            <span class="node-time-badge">${escapeHtml(evt.timestamp)}</span>
            <span class="mono-micro" style="color:var(--color-dim-gray);">[${escapeHtml(evt.id)}]</span>
          </div>
          <span class="node-confidence-pill">${Math.round((evt.confidenceScore || 0.95) * 100)}% CONFIDENCE</span>
        </div>
        <div class="node-title">${escapeHtml(evt.action)}</div>
        
        <div class="node-meta-grid">
          <div>
            <div class="meta-field-label">Actor / Principal</div>
            <div class="meta-field-val" style="color:var(--color-cyber-teal);">${escapeHtml(evt.actor)}</div>
          </div>
          <div>
            <div class="meta-field-label">Target Asset / File</div>
            <div class="meta-field-val">${escapeHtml(evt.target)}</div>
          </div>
          <div>
            <div class="meta-field-label">Telemetry Source</div>
            <div class="meta-field-val" style="color:var(--color-muted-gray);">${escapeHtml(evt.sourceType || "System Logs")}</div>
          </div>
        </div>

        ${evt.evidenceIds && evt.evidenceIds.length > 0 ? `
          <div style="margin-top:0.75rem; font-size:0.75rem; color:var(--color-muted-gray); display:flex; align-items:center; gap:0.4rem;">
            <i data-lucide="file-check-2" style="width:13px; height:13px; color:var(--color-cyber-teal);"></i>
            <span>Verified Evidence Chain: <strong>${evt.evidenceIds.join(", ")}</strong></span>
          </div>
        ` : ''}
      </div>
    `;
  }).join("");
}

function renderAnomalies() {
  const c = getActiveCase();
  const container = document.getElementById("anomalies-container");
  if (!container) return;

  if (c.contradictionRecords.length === 0) {
    container.innerHTML = `<div style="text-align:center; padding:3rem; color:var(--color-dim-gray);">No contradiction records detected for this case.</div>`;
    return;
  }

  container.innerHTML = c.contradictionRecords.map(ctr => {
    const conflictingEvents = c.timelineEvents.filter(e => ctr.conflictingEventIds.includes(e.id));
    const eventA = conflictingEvents[0] || { id: "EVT-A", action: "Event A", timestamp: "N/A", actor: "Actor" };
    const eventB = conflictingEvents[1] || { id: "EVT-B", action: "Event B", timestamp: "N/A", actor: "Actor" };

    return `
      <div class="contradiction-detail-card">
        <div class="contradiction-detail-header">
          <div>
            <div style="display:flex; align-items:center; gap:0.6rem; margin-bottom:0.35rem;">
              <span class="anomaly-severity-badge badge-${ctr.severity}">${escapeHtml(ctr.severity)} SEVERITY</span>
              <span class="mono" style="font-weight:700; color:var(--color-evidence-white); font-size:0.88rem;">${escapeHtml(ctr.id)}</span>
            </div>
            <h3 style="color:var(--color-evidence-white); font-weight:700; font-size:1.05rem;">${escapeHtml(ctr.description)}</h3>
          </div>
          <div style="display:flex; gap:0.5rem;">
            <button class="btn-secondary" style="font-size:0.75rem;" onclick="annotateContradiction('${ctr.id}')">
              <i data-lucide="check-circle" style="width:13px; height:13px;"></i> Confirm Breach Vector
            </button>
          </div>
        </div>

        <!-- Conflicting Events Side-by-Side Comparison -->
        <div class="conflicting-events-grid">
          <div class="conflict-side-box event-a">
            <div class="mono-micro" style="color:var(--color-cyber-teal); margin-bottom:0.35rem;">EVENT A: [${escapeHtml(eventA.id)}]</div>
            <div style="font-weight:600; font-size:0.85rem; color:var(--color-evidence-white); margin-bottom:0.35rem;">${escapeHtml(eventA.action)}</div>
            <div class="mono" style="font-size:0.75rem; color:var(--color-dim-gray);">Time: ${escapeHtml(eventA.timestamp)} | Actor: ${escapeHtml(eventA.actor)}</div>
          </div>
          <div class="conflict-side-box event-b">
            <div class="mono-micro" style="color:var(--color-critical-red); margin-bottom:0.35rem;">EVENT B: [${escapeHtml(eventB.id)}]</div>
            <div style="font-weight:600; font-size:0.85rem; color:var(--color-evidence-white); margin-bottom:0.35rem;">${escapeHtml(eventB.action)}</div>
            <div class="mono" style="font-size:0.75rem; color:var(--color-dim-gray);">Time: ${escapeHtml(eventB.timestamp)} | Actor: ${escapeHtml(eventB.actor)}</div>
          </div>
        </div>

        <div class="anomaly-agent-note" style="margin-top:0.75rem;">
          <strong>Contradiction Agent Analytical Notes:</strong> ${escapeHtml(ctr.agentNotes)}
        </div>
      </div>
    `;
  }).join("");
}

window.annotateContradiction = function(ctrId) {
  showToast(`Flagged contradiction ${ctrId} as confirmed incident breach vector.`);
};

function renderRootCauseView() {
  const c = getActiveCase();
  const rc = c.rootCauseDiagnosis;

  const triggerEl = document.getElementById("rc-primary-trigger-text");
  const chainList = document.getElementById("rc-chain-steps-list");
  const mitigationEl = document.getElementById("rc-mitigation-text");

  if (triggerEl) triggerEl.textContent = rc?.primaryTrigger || "Awaiting multi-agent deduction.";
  if (mitigationEl) mitigationEl.textContent = rc?.mitigationRecommendation || "No remediation playbook generated yet.";

  if (chainList) {
    const steps = rc?.likelyChainOfEvents || [];
    if (steps.length === 0) {
      chainList.innerHTML = `<div style="color:var(--color-dim-gray); font-size:0.84rem;">No causal steps synthesized yet. Execute Agent Pipeline.</div>`;
    } else {
      chainList.innerHTML = steps.map(s => `
        <div class="chain-step-card">
          <div class="step-num-badge">${s.step}</div>
          <div style="flex:1;">
            <div class="mono-micro" style="color:var(--color-cyber-teal); margin-bottom:2px;">[${escapeHtml(s.eventId)}]</div>
            <div style="font-size:0.84rem; color:var(--color-evidence-white); line-height:1.4;">${escapeHtml(s.impact)}</div>
          </div>
        </div>
      `).join("");
    }
  }

  renderCausalGraph();
}

function renderCausalGraph() {
  const svg = document.getElementById("causal-svg-layer");
  if (!svg) return;

  const c = getActiveCase();
  const events = c.timelineEvents.slice(0, 5); // Take top 5 key milestones

  const width = svg.clientWidth || 600;
  const height = svg.clientHeight || 420;

  let nodesHtml = `
    <defs>
      <marker id="arrowhead" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
        <polygon points="0 0, 8 3, 0 6" fill="#0EA5E9"/>
      </marker>
      <filter id="glow" x="-20%" y="-20%" width="140%" height="140%">
        <feGaussianBlur stdDeviation="3" result="blur"/>
        <feComposite in="SourceGraphic" in2="blur" operator="over"/>
      </filter>
    </defs>
  `;

  // Draw grid lines
  for (let x = 40; x < width; x += 60) {
    nodesHtml += `<line x1="${x}" y1="0" x2="${x}" y2="${height}" stroke="rgba(51,65,85,0.2)" stroke-width="1"/>`;
  }

  const positions = [
    { x: 80, y: 80, label: "Patient Zero Ingress", color: "#EF4444" },
    { x: 220, y: 180, label: "Privilege Elevation", color: "#F59E0B" },
    { x: 380, y: 120, label: "C2 Beacon Staging", color: "#0EA5E9" },
    { x: 500, y: 240, label: "Database Exfiltration", color: "#EF4444" },
    { x: 340, y: 340, label: "Anti-Forensics Wipe", color: "#EF4444" }
  ];

  // Draw connecting directed lines
  const links = [
    [0, 1], [1, 2], [2, 3], [1, 4]
  ];

  links.forEach(([src, dst]) => {
    if (positions[src] && positions[dst]) {
      const p1 = positions[src];
      const p2 = positions[dst];
      nodesHtml += `
        <line x1="${p1.x}" y1="${p1.y}" x2="${p2.x}" y2="${p2.y}" 
              stroke="#0EA5E9" stroke-width="2" stroke-dasharray="4 2" marker-end="url(#arrowhead)"/>
      `;
    }
  });

  // Draw nodes
  positions.forEach((p, idx) => {
    const evt = events[idx] || { id: `EVT-${idx + 1}` };
    nodesHtml += `
      <g style="cursor:pointer;" onclick="alert('Causal Graph Node: ${p.label}\\nEvent: ${evt.id}')">
        <circle cx="${p.x}" cy="${p.y}" r="22" fill="#1E293B" stroke="${p.color}" stroke-width="3" filter="url(#glow)"/>
        <text x="${p.x}" y="${p.y + 4}" font-family="JetBrains Mono" font-size="10" font-weight="700" fill="#F8FAFC" text-anchor="middle">N${idx + 1}</text>
        <rect x="${p.x - 70}" y="${p.y + 28}" width="140" height="22" rx="4" fill="rgba(15,23,42,0.9)" stroke="#334155" stroke-width="1"/>
        <text x="${p.x}" y="${p.y + 43}" font-family="Inter" font-size="10" font-weight="600" fill="#F8FAFC" text-anchor="middle">${p.label}</text>
      </g>
    `;
  });

  svg.innerHTML = nodesHtml;
}

function renderReportSheet() {
  const c = getActiveCase();

  const caseIdEl = document.getElementById("rep-case-id");
  const dateEl = document.getElementById("rep-date");
  const classEl = document.getElementById("rep-classification");
  const targetEl = document.getElementById("rep-target");
  const leadEl = document.getElementById("rep-lead");
  const summaryEl = document.getElementById("rep-executive-summary");
  const rootCauseEl = document.getElementById("rep-root-cause");
  const tableBody = document.getElementById("rep-timeline-table-body");
  const contradictionsList = document.getElementById("rep-contradictions-list");
  const mitigationEl = document.getElementById("rep-mitigation");

  if (caseIdEl) caseIdEl.textContent = c.caseId;
  if (dateEl) dateEl.textContent = `${new Date().toISOString().substring(0, 10)} 12:00 UTC`;
  if (classEl) classEl.textContent = c.classification || "CRITICAL INCIDENT";
  if (targetEl) targetEl.textContent = c.targetSystem || "Production Cluster";
  if (leadEl) leadEl.textContent = c.leadAnalyst || "Agent Zero (Lead SOC Forensic Specialist)";
  if (summaryEl) summaryEl.textContent = c.summary;
  if (rootCauseEl) rootCauseEl.textContent = c.rootCauseDiagnosis?.primaryTrigger || "Awaiting deduction.";
  if (mitigationEl) mitigationEl.textContent = c.rootCauseDiagnosis?.mitigationRecommendation || "N/A";

  if (tableBody) {
    tableBody.innerHTML = c.timelineEvents.map(evt => `
      <tr>
        <td class="mono" style="font-size:0.75rem; font-weight:600;">${escapeHtml(evt.timestamp)}</td>
        <td class="mono" style="font-size:0.75rem; color:#0EA5E9;">${escapeHtml(evt.actor)}</td>
        <td>${escapeHtml(evt.action)}</td>
        <td class="mono" style="font-size:0.75rem;">${escapeHtml(evt.target)}</td>
        <td><strong style="color:${evt.status === 'failure' ? '#EF4444' : evt.status === 'warning' ? '#F59E0B' : '#10B981'};">${escapeHtml(evt.status.toUpperCase())}</strong></td>
      </tr>
    `).join("");
  }

  if (contradictionsList) {
    contradictionsList.innerHTML = c.contradictionRecords.map(ctr => `
      <div style="background:#F8FAFC; border:1px solid #E2E8F0; padding:0.75rem 1rem; border-radius:4px; margin-bottom:0.5rem; font-size:0.84rem;">
        <strong style="color:#EF4444;">[${escapeHtml(ctr.severity.toUpperCase())} ANOMALY]:</strong> ${escapeHtml(ctr.description)}
      </div>
    `).join("");
  }
}

// Helpers
function showToast(message) {
  const container = document.getElementById("toast-container");
  if (!container) return;

  const toast = document.createElement("div");
  toast.className = "toast-msg";
  toast.innerHTML = `
    <i data-lucide="info" style="width:16px; height:16px; color:var(--color-cyber-teal);"></i>
    <span>${escapeHtml(message)}</span>
  `;
  container.appendChild(toast);
  refreshLucide();

  setTimeout(() => {
    toast.style.opacity = "0";
    toast.style.transition = "opacity 0.3s ease";
    setTimeout(() => toast.remove(), 300);
  }, 3500);
}

function refreshLucide() {
  if (window.lucide) {
    lucide.createIcons();
  }
}

function escapeHtml(str) {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}
