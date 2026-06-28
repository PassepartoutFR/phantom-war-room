import { Component } from 'react';

// Empêche qu'une erreur de rendu non gérée démonte tout l'arbre React
// (= écran noir). Affiche un fallback lisible à la place.
export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    // visible dans la console pour le debug, sans casser l'UI
    console.error('PHANTOM UI error:', error, info);
  }

  reset = () => this.setState({ error: null });

  render() {
    if (this.state.error) {
      if (this.props.compact) {
        return (
          <div className="error-fallback error-fallback--compact">
            <span>⚠ Panneau indisponible</span>
            <button type="button" onClick={this.reset}>réessayer</button>
          </div>
        );
      }
      return (
        <div className="error-fallback">
          <div className="error-fallback__title">⚠ Une erreur d'affichage est survenue</div>
          <p className="error-fallback__msg">{String(this.state.error?.message || this.state.error)}</p>
          <div className="error-fallback__actions">
            <button type="button" className="primary" onClick={() => window.location.reload()}>
              Recharger
            </button>
            <button type="button" onClick={this.reset}>Réessayer</button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
