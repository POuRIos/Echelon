#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use masque_lantern_studio::models::WindowGeometry;
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::sync_util::lock_unpoison;
use masque_lantern_studio::win_native::{
    acquire_single_instance, apply_windows_dwm, enable_per_monitor_dpi_v2,
    generate_app_icon_rgba, get_primary_work_area_logical, open_folder_in_explorer,
    sanitize_geometry,
};
use muda::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use std::net::SocketAddr;
use std::sync::Arc;
use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::{Icon as TaoIcon, WindowBuilder};
use tray_icon::{Icon as TrayIcon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use wry::WebViewBuilder;

#[cfg(windows)]
use tao::platform::windows::WindowExtWindows;

#[derive(Debug, Clone)]
enum UserEvent {
    FocusWindow,
    SetTheme(bool),
    TrayMenu(String),
    TrayClick,
    QuitApp,
}

struct CliArgs {
    headless: bool,
    minimized: bool,
    port: Option<u16>,
}

fn parse_args() -> CliArgs {
    let mut headless = false;
    let mut minimized = false;
    let mut port = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--headless" => headless = true,
            "--minimized" => minimized = true,
            "--port" => {
                if let Some(p) = args.next().and_then(|v| v.parse::<u16>().ok()) {
                    port = Some(p);
                }
            }
            _ => {}
        }
    }
    CliArgs {
        headless,
        minimized,
        port,
    }
}

fn main() {
    enable_per_monitor_dpi_v2();
    let cli = parse_args();
    let storage = AppStorage::new();
    let mut initial_settings = storage.load_settings();
    if let Some(p) = cli.port {
        initial_settings.port = p;
    }
    let port = initial_settings.port;

    // Single-instance guard (skip in headless mode so smoke-tests on custom ports can run alongside GUI)
    let _singleton_guard = if !cli.headless {
        match acquire_single_instance("Local\\MasqueLanternStudio_Singleton_v1") {
            Some(g) => Some(g),
            None => {
                use std::io::Write;
                let target_port = storage.load_runtime_port().unwrap_or(port);
                if let Ok(mut stream) = std::net::TcpStream::connect_timeout(
                    &SocketAddr::from(([127, 0, 0, 1], target_port)),
                    std::time::Duration::from_millis(800),
                ) {
                    let tok_hdr = storage
                        .load_runtime_token()
                        .map(|t| format!("X-Echelon-Focus-Token: {t}\r\n"))
                        .unwrap_or_default();
                    let req = format!(
                        "POST /api/internal/focus HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n{tok_hdr}Content-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(req.as_bytes());
                }
                return;
            }
        }
    } else {
        None
    };

    if cli.headless {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        rt.block_on(async move {
            let state = AppState::new(None, None);
            let bind_host = if initial_settings.lan_share {
                "0.0.0.0"
            } else {
                "127.0.0.1"
            };
            let addr: SocketAddr = format!("{bind_host}:{port}").parse().unwrap();
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .expect("bind headless server");
            let actual_addr = listener.local_addr().unwrap();
            state
                .runtime_port
                .store(actual_addr.port(), std::sync::atomic::Ordering::Relaxed);
            println!("Echelon headless listening on http://{actual_addr}");
            let shutdown_state = state.clone();
            axum::serve(
                listener,
                build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .expect("serve");
            shutdown_state.vpn.disconnect_sync();
            shutdown_state.psiphon.stop_sync();
            shutdown_state.flush_dirty_identities();
            shutdown_state.storage.remove_runtime_port();
            shutdown_state.storage.remove_runtime_token();
        });
        return;
    }

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy_focus = event_loop.create_proxy();
    let proxy_theme = event_loop.create_proxy();
    let proxy_quit = event_loop.create_proxy();

    let focus_cb: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let _ = proxy_focus.send_event(UserEvent::FocusWindow);
    });
    let theme_cb: Arc<dyn Fn(bool) + Send + Sync> = Arc::new(move |dark| {
        let _ = proxy_theme.send_event(UserEvent::SetTheme(dark));
    });

    let state = AppState::new(Some(focus_cb), Some(theme_cb));
    state.set_quit_callback(Arc::new(move || {
        let _ = proxy_quit.send_event(UserEvent::QuitApp);
    }));
    // Best-effort cleanup on unexpected panics and console/shutdown signals
    {
        let panic_state = state.clone();
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            panic_state.vpn.disconnect_sync();
            panic_state.psiphon.stop_sync();
            panic_state.storage.remove_runtime_port();
            panic_state.storage.remove_runtime_token();
            prev_hook(info);
        }));
        let ctrl_state = state.clone();
        masque_lantern_studio::win_native::install_console_ctrl_handler(move || {
            ctrl_state.vpn.disconnect_sync();
            ctrl_state.psiphon.stop_sync();
            ctrl_state.storage.remove_runtime_port();
            ctrl_state.storage.remove_runtime_token();
        });
    }
    state
        .runtime_port
        .store(port, std::sync::atomic::Ordering::Relaxed);
    let server_state = state.clone();
    let bind_host = if initial_settings.lan_share {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };

    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<(u16, tokio::runtime::Handle, tokio::sync::oneshot::Sender<()>)>();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let rt_handle = rt.handle().clone();
        rt.block_on(async move {
            let mut bound_port = port;
            let listener = match tokio::net::TcpListener::bind(format!("{bind_host}:{port}")).await {
                Ok(l) => l,
                Err(_) => {
                    let l = tokio::net::TcpListener::bind(format!("{bind_host}:0"))
                        .await
                        .expect("bind fallback port");
                    bound_port = l.local_addr().unwrap().port();
                    server_state
                        .runtime_port
                        .store(bound_port, std::sync::atomic::Ordering::Relaxed);
                    l
                }
            };
            server_state.storage.save_runtime_port(bound_port);
            if let Err(e) = server_state.storage.save_runtime_token(&server_state.focus_token) {
                eprintln!("FATAL: failed to persist ACL-protected runtime.token: {e}");
                std::process::exit(1);
            }
            let (bg_stop_tx, bg_stop_rx) = tokio::sync::watch::channel(false);
            let bg_state = server_state.clone();
            let mut bg_rx1 = bg_stop_rx.clone();
            tokio::spawn(async move {
                loop {
                    let mins = lock_unpoison(&bg_state.settings).auto_refresh_mins;
                    let sleep_secs = if mins == 0 { 60 } else { mins.max(1) * 60 };
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(sleep_secs)) => {
                            if lock_unpoison(&bg_state.settings).auto_refresh_mins > 0 {
                                let _ = bg_state.lantern_client.fetch(None, None, true).await;
                            }
                        }
                        _ = bg_rx1.changed() => break,
                    }
                }
            });
            let flush_state = server_state.clone();
            let mut bg_rx2 = bg_stop_rx;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {
                            flush_state.flush_dirty_identities();
                        }
                        _ = bg_rx2.changed() => break,
                    }
                }
            });
            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
            let _ = ready_tx.send((bound_port, rt_handle, shutdown_tx));
            let _ = axum::serve(
                listener,
                build_router(server_state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
                let _ = bg_stop_tx.send(true);
            })
            .await;
        });
    });

    let (actual_port, rt_handle, shutdown_tx) = ready_rx.recv().expect("server startup");
    let mut shutdown_tx = Some(shutdown_tx);
    let url = format!("http://127.0.0.1:{actual_port}/");

    let (icon_rgba, icon_w, icon_h) = generate_app_icon_rgba();
    let tao_icon = TaoIcon::from_rgba(icon_rgba.clone(), icon_w, icon_h).ok();
    let tray_icon_img = TrayIcon::from_rgba(icon_rgba, icon_w, icon_h).ok();

    let (work_w, work_h) = get_primary_work_area_logical();
    let init_w = ((work_w as f64) * 0.90).clamp(640.0, 1260.0);
    let init_h = ((work_h as f64) * 0.88).clamp(480.0, 820.0);
    let app_title = concat!("Echelon v", env!("CARGO_PKG_VERSION"));

    let mut wb = WindowBuilder::new()
        .with_title(app_title)
        .with_inner_size(LogicalSize::new(init_w, init_h))
        .with_min_inner_size(LogicalSize::new(420.0, 380.0))
        .with_visible(!cli.minimized && !initial_settings.start_minimized);

    if let Some(ic) = tao_icon {
        wb = wb.with_window_icon(Some(ic));
    }

    if let Some(geom) = initial_settings.window_geometry.clone() {
        let g = sanitize_geometry(geom);
        wb = wb
            .with_position(LogicalPosition::new(g.x as f64, g.y as f64))
            .with_inner_size(LogicalSize::new(g.width as f64, g.height as f64))
            .with_maximized(g.maximized);
    }

    let window = wb.build(&event_loop).expect("build window");

    #[cfg(windows)]
    {
        let dark = initial_settings.theme != "light";
        apply_windows_dwm(window.hwnd() as isize, dark);
    }

    let allowed_origin_prefix = format!("http://127.0.0.1:{actual_port}");
    let allowed_origin_localhost = format!("http://localhost:{actual_port}");
    let nav_prefix = allowed_origin_prefix.clone();
    let nav_localhost = allowed_origin_localhost.clone();
    let win_prefix = allowed_origin_prefix;
    let win_localhost = allowed_origin_localhost;
    let _webview = WebViewBuilder::new()
        .with_url(&url)
        .with_navigation_handler(move |target| {
            let trimmed = target.trim();
            if trimmed == "about:blank"
                || trimmed.starts_with(&format!("{nav_prefix}/"))
                || trimmed == nav_prefix
                || trimmed.starts_with(&format!("{nav_localhost}/"))
                || trimmed == nav_localhost
            {
                return true;
            }
            if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
                // Open external links in the OS browser without passing any local session token
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    let _ = std::process::Command::new("cmd")
                        .args(["/C", "start", "", trimmed])
                        .creation_flags(0x0800_0000)
                        .spawn();
                }
            }
            false
        })
        .with_new_window_req_handler(move |target| {
            let trimmed = target.trim();
            let is_local = trimmed.starts_with(&format!("{win_prefix}/"))
                || trimmed == win_prefix
                || trimmed.starts_with(&format!("{win_localhost}/"))
                || trimmed == win_localhost;
            if !is_local && (trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    let _ = std::process::Command::new("cmd")
                        .args(["/C", "start", "", trimmed])
                        .creation_flags(0x0800_0000)
                        .spawn();
                }
                return false;
            }
            is_local
        })
        .build(&window)
        .expect("build webview2");

    // Native Windows System Tray
    let tray_menu = Menu::new();
    let item_open = MenuItem::with_id("open", concat!("Open Echelon v", env!("CARGO_PKG_VERSION")), true, None);
    let item_minimize_tray = MenuItem::with_id("minimize_tray", "Hide to System Tray", true, None);
    let item_disconnect_vpn = MenuItem::with_id("disconnect_vpn", "Disconnect Built-In VPN", true, None);
    let item_refresh = MenuItem::with_id("refresh_lantern", "Refresh Lantern Servers Now", true, None);
    let item_copy_clash = MenuItem::with_id("copy_clash", "Copy Mixed Clash Sub URL", true, None);
    let item_copy_sb = MenuItem::with_id("copy_singbox", "Copy Mixed sing-box Sub URL", true, None);
    let item_copy_links = MenuItem::with_id("copy_links", "Copy Mixed Links Sub URL", true, None);
    let item_data_dir = MenuItem::with_id("data_dir", "Open Data Folder", true, None);
    let item_quit = MenuItem::with_id("quit", "Quit Completely", true, None);
    let _ = tray_menu.append(&item_open);
    let _ = tray_menu.append(&item_minimize_tray);
    let _ = tray_menu.append(&item_disconnect_vpn);
    let _ = tray_menu.append(&item_refresh);
    let _ = tray_menu.append(&PredefinedMenuItem::separator());
    let _ = tray_menu.append(&item_copy_clash);
    let _ = tray_menu.append(&item_copy_sb);
    let _ = tray_menu.append(&item_copy_links);
    let _ = tray_menu.append(&PredefinedMenuItem::separator());
    let _ = tray_menu.append(&item_data_dir);
    let _ = tray_menu.append(&item_quit);

    let mut tray_slot = tray_icon_img.and_then(|icon| {
        TrayIconBuilder::new()
            .with_menu(Box::new(tray_menu))
            .with_tooltip(app_title)
            .with_icon(icon)
            .build()
            .ok()
    });

    let proxy_menu = event_loop.create_proxy();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        let _ = proxy_menu.send_event(UserEvent::TrayMenu(event.id.0));
    }));
    let proxy_tray = event_loop.create_proxy();
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = event
        {
            let _ = proxy_tray.send_event(UserEvent::TrayClick);
        }
    }));

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(UserEvent::FocusWindow) | Event::UserEvent(UserEvent::TrayClick) => {
                window.set_visible(true);
                window.set_minimized(false);
                window.set_focus();
            }
            Event::UserEvent(UserEvent::SetTheme(dark)) => {
                #[cfg(windows)]
                apply_windows_dwm(window.hwnd() as isize, dark);
                #[cfg(not(windows))]
                let _ = dark;
            }
            Event::UserEvent(UserEvent::TrayMenu(id)) => match id.as_str() {
                "open" => {
                    window.set_visible(true);
                    window.set_minimized(false);
                    window.set_focus();
                }
                "minimize_tray" => {
                    window.set_visible(false);
                }
                "disconnect_vpn" => {
                    state.vpn.disconnect_sync();
                }
                "refresh_lantern" => {
                    let st = state.clone();
                    rt_handle.spawn(async move {
                        let _ = st.lantern_client.fetch(None, None, true).await;
                    });
                }
                "copy_clash" | "copy_singbox" | "copy_links" => {
                    let s = lock_unpoison(&state.settings).clone();
                    let host = if s.lan_share {
                        masque_lantern_studio::win_native::get_lan_ipv4()
                            .unwrap_or_else(|| "127.0.0.1".into())
                    } else {
                        "127.0.0.1".into()
                    };
                    let fmt = match id.as_str() {
                        "copy_clash" => "clash",
                        "copy_singbox" => "singbox",
                        _ => "links",
                    };
                    let tok_q = s
                        .sub_token
                        .as_deref()
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .map(|t| format!("&token={}", urlencoding::encode(t)))
                        .unwrap_or_default();
                    let sub = format!("http://{host}:{actual_port}/sub?mode=mixed&format={fmt}{tok_q}");
                    if let Ok(mut cb) = arboard::Clipboard::new() {
                        let _ = cb.set_text(sub);
                    }
                }
                "data_dir" => {
                    let _ = open_folder_in_explorer(state.storage.data_dir());
                }
                "quit" => {
                    perform_clean_shutdown(&window, &state, &mut tray_slot, &mut shutdown_tx);
                    *control_flow = ControlFlow::Exit;
                }
                _ => {}
            },
            Event::UserEvent(UserEvent::QuitApp) => {
                perform_clean_shutdown(&window, &state, &mut tray_slot, &mut shutdown_tx);
                *control_flow = ControlFlow::Exit;
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                perform_clean_shutdown(&window, &state, &mut tray_slot, &mut shutdown_tx);
                *control_flow = ControlFlow::Exit;
            }
            Event::LoopDestroyed => {
                std::process::exit(0);
            }
            _ => {}
        }
    });
}

fn perform_clean_shutdown(
    window: &tao::window::Window,
    state: &Arc<AppState>,
    tray_slot: &mut Option<tray_icon::TrayIcon>,
    shutdown_tx: &mut Option<tokio::sync::oneshot::Sender<()>>,
) {
    state.vpn.disconnect_sync();
    state.psiphon.stop_sync();
    save_window_geometry(window, state);
    state.flush_dirty_identities();
    state.storage.remove_runtime_port();
    state.storage.remove_runtime_token();
    window.set_visible(false);
    tray_slot.take();
    if let Some(tx) = shutdown_tx.take() {
        let _ = tx.send(());
    }
    std::process::exit(0);
}

fn save_window_geometry(window: &tao::window::Window, state: &Arc<AppState>) {
    if window.is_minimized() {
        return;
    }
    let scale = window.scale_factor();
    let pos = window
        .outer_position()
        .map(|p| p.to_logical::<i32>(scale))
        .unwrap_or(LogicalPosition::new(100, 80));
    let size = window.inner_size().to_logical::<u32>(scale);
    if size.width < 300 || size.height < 200 || pos.x < -10000 || pos.y < -10000 {
        return;
    }
    let geom = WindowGeometry {
        x: pos.x,
        y: pos.y,
        width: size.width,
        height: size.height,
        maximized: window.is_maximized(),
    };
    let mut s = lock_unpoison(&state.settings);
    s.window_geometry = Some(geom);
    let _ = state.storage.save_settings(&s);
}
