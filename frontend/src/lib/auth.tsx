import React, { createContext, useContext, useEffect, useState } from "react";
import { api, getStoredToken, setStoredToken, type User } from "./api";

interface AuthContextValue {
  user: User | null;
  token: string | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, fullName: string, password: string, role: string) => Promise<void>;
  logout: () => void;
  canMutate: boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(getStoredToken());
  const [loading, setLoading] = useState<boolean>(!!getStoredToken());

  useEffect(() => {
    const onUnauthorized = () => {
      setStoredToken(null);
      setToken(null);
      setUser(null);
    };
    window.addEventListener("sentinelai:unauthorized", onUnauthorized);
    return () => window.removeEventListener("sentinelai:unauthorized", onUnauthorized);
  }, []);

  useEffect(() => {
    const currentToken = getStoredToken();
    if (!currentToken) {
      setLoading(false);
      return;
    }
    api
      .me()
      .then((u) => {
        setUser(u);
        setToken(currentToken);
      })
      .catch(() => {
        setStoredToken(null);
        setToken(null);
        setUser(null);
      })
      .finally(() => setLoading(false));
  }, []);

  const login = async (email: string, password: string) => {
    const res = await api.login(email, password);
    setStoredToken(res.access_token);
    setToken(res.access_token);
    setUser(res.user);
  };

  const register = async (email: string, fullName: string, password: string, role: string) => {
    const res = await api.register({ email, full_name: fullName, password, role });
    setStoredToken(res.access_token);
    setToken(res.access_token);
    setUser(res.user);
  };

  const logout = () => {
    setStoredToken(null);
    setToken(null);
    setUser(null);
  };

  const canMutate = user ? user.role === "admin" || user.role === "analyst" : false;

  return (
    <AuthContext.Provider value={{ user, token, loading, login, register, logout, canMutate }}>
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
