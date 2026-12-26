//! Graphics-API fingerprinting from direct dependency names.
//!
//! This is a heuristic mirror of `chimera.artifact_inspection._graphics`:
//! it matches direct library/import names only, never arbitrary strings in the
//! binary, and never proves that an API is actually used at runtime.

/// Return sorted, de-duplicated graphics API hints, or `None` when the
/// inspector could not determine dependencies at all.
pub fn graphics_apis(dependencies: Option<&[String]>) -> Option<Vec<String>> {
    let deps = dependencies?;
    let mut apis: Vec<String> = Vec::new();
    for dependency in deps {
        let full = dependency.to_ascii_lowercase();
        let name = full.rsplit('/').next().unwrap_or(&full);
        let name = name.rsplit('\\').next().unwrap_or(name);

        if let Some(api) = direct3d(name) {
            push(&mut apis, api);
        }
        if name == "dxgi.dll" {
            push(&mut apis, "DXGI".to_string());
        }
        if name == "d2d1.dll" {
            push(&mut apis, "Direct2D".to_string());
        }
        if prefixed(name, "vulkan", true) || name.contains("moltenvk") {
            push(&mut apis, "Vulkan".to_string());
        }
        if name == "opengl32.dll"
            || so_prefixed(name, &["libgl", "libglx", "libopengl"])
            || full.contains("/opengl.framework/")
        {
            push(&mut apis, "OpenGL".to_string());
        }
        if prefixed(name, "egl", true) {
            push(&mut apis, "EGL".to_string());
        }
        if gles(name) {
            push(&mut apis, "OpenGL ES".to_string());
        }
        if full.contains("/metal.framework/") || name == "metal" {
            push(&mut apis, "Metal".to_string());
        }
    }
    apis.sort();
    Some(apis)
}

fn push(apis: &mut Vec<String>, api: String) {
    if !apis.contains(&api) {
        apis.push(api);
    }
}

/// `d3d(8|9|10|11|12)(core)?.dll`
fn direct3d(name: &str) -> Option<String> {
    let rest = name.strip_prefix("d3d")?.strip_suffix(".dll")?;
    let digits = rest.strip_suffix("core").unwrap_or(rest);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("Direct3D {digits}"))
}

/// `^(?:lib)?{stem}(?:[-.]|$)` — `lib` is optional when `allow_lib` is true.
fn prefixed(name: &str, stem: &str, allow_lib: bool) -> bool {
    let candidate = if allow_lib {
        name.strip_prefix("lib").unwrap_or(name)
    } else {
        name
    };
    match candidate.strip_prefix(stem) {
        Some(rest) => rest.starts_with('-') || rest.starts_with('.') || rest.is_empty(),
        None => false,
    }
}

/// `^lib(?:gl|glx|opengl)\.so(?:\.|$)`
fn so_prefixed(name: &str, stems: &[&str]) -> bool {
    for stem in stems {
        if let Some(rest) = name.strip_prefix(stem) {
            if let Some(tail) = rest.strip_prefix(".so") {
                if tail.is_empty() || tail.starts_with('.') {
                    return true;
                }
            }
        }
    }
    false
}

/// `^(?:lib)?gles(?:v[123])?(?:[_a-z0-9]*)\.`
fn gles(name: &str) -> bool {
    let candidate = name.strip_prefix("lib").unwrap_or(name);
    let Some(rest) = candidate.strip_prefix("gles") else {
        return false;
    };
    let rest = strip_version(rest);
    let rest =
        rest.trim_start_matches(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    // `^(?:lib)?gles(?:v[123])?(?:[_a-z0-9]*)\.` — a dot must follow the prefix.
    rest.starts_with('.')
}

fn strip_version(rest: &str) -> &str {
    if let Some(tail) = rest.strip_prefix('v') {
        let mut chars = tail.chars();
        if matches!(chars.next(), Some('1'..='3')) {
            return chars.as_str();
        }
    }
    rest
}

#[cfg(test)]
mod tests {
    use super::graphics_apis;

    fn deps(names: &[&str]) -> Option<Vec<String>> {
        let owned: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        graphics_apis(Some(&owned))
    }

    #[test]
    fn none_when_dependencies_unknown() {
        assert_eq!(graphics_apis(None), None);
    }

    #[test]
    fn detects_python_reference_cases() {
        assert_eq!(
            deps(&["kernel32.dll", "d3d11.dll", "DXGI.dll", "d3d9core.dll"]).unwrap(),
            vec!["DXGI", "Direct3D 11", "Direct3D 9"]
        );
        assert_eq!(
            deps(&[
                "libc.so.6",
                "libvulkan.so.1",
                "libGL.so.1",
                "libEGL.so.1",
                "libGLESv2.so.2"
            ])
            .unwrap(),
            vec!["EGL", "OpenGL", "OpenGL ES", "Vulkan"]
        );
        assert_eq!(
            deps(&[
                "/System/Library/Frameworks/Metal.framework/Metal",
                "/System/Library/Frameworks/OpenGL.framework/OpenGL"
            ])
            .unwrap(),
            vec!["Metal", "OpenGL"]
        );
        assert_eq!(
            deps(&["MoltenVK.dylib", "opengl32.dll", "d2d1.dll", "vulkan-1.dll"]).unwrap(),
            vec!["Direct2D", "OpenGL", "Vulkan"]
        );
        assert_eq!(
            deps(&["libc.so.6", "user32.dll"]).unwrap(),
            Vec::<String>::new()
        );
    }
}
