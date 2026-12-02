import { Component, type ErrorInfo, type ReactNode } from 'react';
import { CircleAlert } from 'lucide-react';
import { notify } from '../lib/notify';

/** Last line of defence: a crashing tool shows a message instead of blanking the whole application. */
export class ErrorBoundary extends Component<{ children: ReactNode; resetKey?: string }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    notify('error', 'A tool crashed', error.message);
    console.error(error, info.componentStack);
  }

  componentDidUpdate(prev: { resetKey?: string }) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null });
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div role="alert" className="card-pad m-4 flex gap-3">
        <CircleAlert className="mt-0.5 shrink-0 text-danger" size={18} />
        <div className="min-w-0">
          <div className="font-semibold">Something went wrong in this view</div>
          <p className="mt-1 text-[13px] break-words text-muted">{this.state.error.message}</p>
          <p className="mt-2 text-[13px] text-muted">Your cases and evidence records are stored separately and are not affected. Reload the page to continue.</p>
          <button className="btn mt-3" onClick={() => this.setState({ error: null })}>Try again</button>
        </div>
      </div>
    );
  }
}
