import { Fragment, h, render } from 'preact';

export interface RouteTab {
  label: string;
  href: string;
  active: boolean;
}

interface HeaderProps {
  name: string;
  logo: string;
  label: string;
  tabs: RouteTab[];
}

interface TrafficActions {
  units: HTMLElement[];
  services?: (event: MouseEvent) => void;
  custom?: (event: MouseEvent) => void;
  addRoute?: (event: MouseEvent) => void;
}

interface ExitGroup extends TrafficActions {
  key: string;
  name: string;
  direction?: HTMLElement;
  heading?: HTMLElement;
  actions?: HTMLElement;
  settings?: HTMLElement;
  proxySettings?: HTMLElement;
  wanTraffic?: TrafficActions;
  customRoutes?: CustomRoute[];
}

interface CustomRoute extends TrafficActions {
  key: string;
  name: string;
  status?: HTMLElement;
  throughWan?: boolean;
  settings?: HTMLElement;
  actions?: HTMLElement;
}

interface ExitLabels {
  throughWan: string;
  wanServices: string;
  services: string;
  custom: string;
  customMenu: string;
  addRoute: string;
}

function NativeControl({ node, className }: { node: HTMLElement; className?: string }) {
  return <div class={className} ref={element => {
    if (element && element.firstChild !== node) element.replaceChildren(node);
  }} />;
}

function RoutingHeader({ name, logo, label, tabs }: HeaderProps) {
  return <section class="xroute-routing-shell">
    <div class="xroute-routing-brand">
      <div class="xroute-routing-name">
        <img src={logo} alt="" width="34" height="34" />
        <strong dir="ltr">{name}</strong>
      </div>
    </div>
    {tabs.length > 0 && <nav class="xroute-routing-tabs" aria-label={label}>
      {tabs.map(tab => <a key={tab.href} href={tab.href} aria-current={tab.active ? 'page' : undefined}>{tab.label}</a>)}
    </nav>}
  </section>;
}

function TrafficSection({ traffic, labels, wan = false, throughWan = wan, title, status }: {
  traffic: TrafficActions; labels: ExitLabels; wan?: boolean; throughWan?: boolean; title?: string; status?: HTMLElement;
}) {
  return <div class={wan ? 'sbg-device-wan' : 'xroute-exit-body'}>
      {(title || throughWan || traffic.services || traffic.custom) && <div class="xroute-exit-traffic-bar">
        {title ? <div class="xroute-custom-traffic-label"><strong>{title}</strong>{status && <NativeControl node={status} />}</div> : throughWan && <span>{labels.throughWan}</span>}
        {(traffic.services || traffic.custom) && <div class="xroute-exit-add">
          {traffic.services && <button type="button" class="xroute-exit-service-action"
            aria-label={wan ? labels.wanServices : undefined} onClick={traffic.services}>{labels.services}</button>}
          {traffic.custom && (traffic.addRoute ? <details class="sbg-add-menu xroute-custom-rule-menu"
            onKeyDown={event => {
              if (event.key !== 'Escape' || !event.currentTarget.open) return;
              event.currentTarget.open = false;
              event.currentTarget.querySelector('summary')?.focus();
            }}>
            <summary class="cbi-button">{labels.customMenu}</summary>
            <div class="sbg-add-menu-options">
              <button type="button" class="cbi-button" onClick={event => {
                event.currentTarget.closest('details')!.open = false;
                traffic.custom?.(event);
              }}>{labels.custom}</button>
              <button type="button" class="cbi-button" onClick={event => {
                event.currentTarget.closest('details')!.open = false;
                traffic.addRoute?.(event);
              }}>{labels.addRoute}</button>
            </div>
          </details> : <button type="button" onClick={traffic.custom}>{labels.customMenu}</button>)}
        </div>}
      </div>}
      {traffic.units.length > 0 && <ul class="xroute-exit-members" ref={element => {
        if (element) element.replaceChildren(...traffic.units);
      }} />}
  </div>;
}

function ExitCard({ group, labels }: { group: ExitGroup; labels: ExitLabels }) {
  return <li class="xroute-exit-card" data-route-key={group.key}>
    <div class="xroute-exit-header">
      {group.heading && <NativeControl node={group.heading} className="xroute-exit-heading" />}
      {group.direction ? <NativeControl node={group.direction} className="xroute-exit-title" /> :
        !group.heading && <h4>{group.name}</h4>}
      {group.actions && <NativeControl node={group.actions} className="xroute-exit-actions" />}
    </div>
    {group.settings && <NativeControl node={group.settings} className="xroute-exit-settings" />}
    {(group.units.length > 0 || group.services || group.custom) && <TrafficSection traffic={group} labels={labels} />}
    {group.proxySettings && <NativeControl node={group.proxySettings} />}
    {group.customRoutes?.map(route => <section class="xroute-custom-traffic" key={route.key} aria-label={route.name}>
      <TrafficSection traffic={route} labels={labels} throughWan={route.throughWan} title={route.throughWan ? undefined : route.name} status={route.status} />
      {route.settings && <NativeControl node={route.settings} />}
      {route.actions && <NativeControl node={route.actions} />}
    </section>)}
    {group.wanTraffic && <TrafficSection traffic={group.wanTraffic} labels={labels} wan />}
  </li>;
}

export function renderHeader(container: HTMLElement, props: HeaderProps) {
  render(<RoutingHeader {...props} />, container);
}

export function renderGroups(container: HTMLElement, groups: ExitGroup[], labels: ExitLabels) {
  render(<>{groups.map(group => <ExitCard key={group.key} group={group} labels={labels} />)}</>, container);
}

