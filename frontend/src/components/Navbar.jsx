import React from "react";
import { Link, useNavigate } from "react-router-dom";
import { LogOut, ShieldCheck } from "lucide-react";
import { useAuth } from "../context/AuthContext";

export default function Navbar() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  return (
    <header className="navbar">
      <div className="container navbar-inner">
        <Link to={user ? "/dashboard" : "/login"} className="brand">
          <span className="brand-icon">
            <ShieldCheck size={20} />
          </span>
          <span>SecureVault</span>
        </Link>

        <nav className="nav-actions">
          {user ? (
            <>
              <span className="user-pill">
                {user.full_name} ({user.email})
              </span>
              <button type="button" className="btn btn-secondary btn-sm" onClick={handleLogout}>
                <LogOut size={15} />
                Logout
              </button>
            </>
          ) : (
            <>
              <Link to="/login" className="btn btn-secondary btn-sm">
                Sign In
              </Link>
              <Link to="/register" className="btn btn-primary btn-sm">
                Create Account
              </Link>
            </>
          )}
        </nav>
      </div>
    </header>
  );
}
