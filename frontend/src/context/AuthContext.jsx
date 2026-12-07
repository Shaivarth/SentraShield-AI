import React, { createContext, useContext, useEffect, useState } from "react";
import api from "../api/client";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    try {
      const raw = localStorage.getItem("sentrashield_user");
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  });
  const [token, setToken] = useState(() => localStorage.getItem("sentrashield_token"));
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const onUnauthorized = () => {
      setUser(null);
      setToken(null);
    };
    window.addEventListener("sentrashield:unauthorized", onUnauthorized);
    return () => window.removeEventListener("sentrashield:unauthorized", onUnauthorized);
  }, []);

  const persistSession = (data) => {
    localStorage.setItem("sentrashield_token", data.access_token);
    localStorage.setItem("sentrashield_user", JSON.stringify(data.user));
    setToken(data.access_token);
    setUser(data.user);
  };

  const login = async (username, password) => {
    setLoading(true);
    try {
      const { data } = await api.post("/api/auth/login", { username, password });
      persistSession(data);
      return data.user;
    } finally {
      setLoading(false);
    }
  };

  const register = async (username, email, password, role = "analyst") => {
    setLoading(true);
    try {
      const { data } = await api.post("/api/auth/register", {
        username,
        email,
        password,
        role,
      });
      persistSession(data);
      return data.user;
    } finally {
      setLoading(false);
    }
  };

  const logout = () => {
    localStorage.removeItem("sentrashield_token");
    localStorage.removeItem("sentrashield_user");
    setToken(null);
    setUser(null);
  };

  const canWrite = user?.role === "admin" || user?.role === "analyst";

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isAuthenticated: Boolean(token && user),
        canWrite,
        loading,
        login,
        register,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
