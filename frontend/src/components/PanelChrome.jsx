export default function PanelChrome({ title, badge, children, style, noPad }) {
  return (
    <div className="panel-chrome" style={style}>
      <div className="panel-chrome__head">
        <span className="panel-chrome__title">{title}</span>
        {badge != null && <span className="panel-chrome__badge">{badge}</span>}
      </div>
      <div className={`panel-chrome__body${noPad ? ' panel-chrome__body--flush' : ''}`}>
        {children}
      </div>
    </div>
  );
}