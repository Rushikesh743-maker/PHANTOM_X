import { create } from "zustand";
import { UserRole } from "../types";

export function isTokenValid(token: string | null): boolean {
  if (!token) return false;
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return false;
    const payload = JSON.parse(atob(parts[1]));
    if (payload.exp && payload.exp * 1000 < Date.now()) {
      return false; // Token is expired
    }
    return true;
  } catch {
    return false;
  }
}

interface AuthState {
  isAuthenticated: boolean;
  token: string | null;
  userEmail: string | null;
  userRole: UserRole | null;
  setAuth: (token: string, email: string, role: UserRole) => void;
  logout: () => void;
  checkAuth: () => boolean;
}

// Initial hydration & cleanup of expired / malformed token
const storedToken = localStorage.getItem("phantom_token");
const isInitialValid = isTokenValid(storedToken);

if (!isInitialValid && storedToken) {
  localStorage.removeItem("phantom_token");
  localStorage.removeItem("phantom_email");
  localStorage.removeItem("phantom_role");
}

export const useAuthStore = create<AuthState>((set, get) => ({
  isAuthenticated: isInitialValid,
  token: isInitialValid ? storedToken : null,
  userEmail: isInitialValid ? localStorage.getItem("phantom_email") : null,
  userRole: isInitialValid ? ((localStorage.getItem("phantom_role") as UserRole) || null) : null,

  setAuth: (token: string, email: string, role: UserRole) => {
    localStorage.setItem("phantom_token", token);
    localStorage.setItem("phantom_email", email);
    localStorage.setItem("phantom_role", role);
    set({ isAuthenticated: true, token, userEmail: email, userRole: role });
  },

  logout: () => {
    localStorage.removeItem("phantom_token");
    localStorage.removeItem("phantom_email");
    localStorage.removeItem("phantom_role");
    set({ isAuthenticated: false, token: null, userEmail: null, userRole: null });
  },

  checkAuth: () => {
    const currentToken = get().token || localStorage.getItem("phantom_token");
    const valid = isTokenValid(currentToken);
    if (!valid && get().isAuthenticated) {
      get().logout();
    }
    return valid;
  },
}));


