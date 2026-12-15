import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './index.css';
import './appearance.css';
import { applyAppearance, readAppearance } from './config/appearance';

applyAppearance(readAppearance());

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
