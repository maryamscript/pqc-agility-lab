import React from "react";
import ReactDOM from "react-dom/client";
// Fonts are bundled, so the demo looks the same without an internet connection.
import "@fontsource-variable/newsreader";
import "@fontsource-variable/instrument-sans";
import "@fontsource-variable/jetbrains-mono";
import App from "./App";
import "./styles.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
