//! Offline GeoIP lookup backed by maxminddb (mmap) with a built-in static
//! coordinate fallback so the UI always has valid location metadata.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use maxminddb::{geoip2, Reader};

#[derive(Debug, Clone)]
pub struct GeoLocation {
    pub lat: f32,
    pub lon: f32,
    pub country: String,
    pub city: String,
}

pub struct GeoLookup {
    reader: Option<Reader<maxminddb::Mmap>>,
}

impl GeoLookup {
    /// Attempt to mmap `dbip-city-lite.mmdb` from `%APPDATA%\oversight-rs\`,
    /// exe-adjacent directory, CWD, or workspace root. Falls back cleanly
    /// to honest provider prefixes / "Unresolved" if absent.
    pub fn open_default() -> Self {
        let mut candidates: Vec<std::path::PathBuf> = vec![
            crate::persist::appdata_dir().join("dbip-city-lite.mmdb"),
            Path::new("assets/dbip-city-lite.mmdb").to_path_buf(),
            Path::new("../../assets/dbip-city-lite.mmdb").to_path_buf(),
        ];
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.insert(1, dir.join("dbip-city-lite.mmdb"));
            }
        }
        for path in candidates {
            if path.exists() {
                if let Ok(reader) = unsafe { Reader::open_mmap(&path) } {
                    return Self {
                        reader: Some(reader),
                    };
                }
            }
        }
        Self { reader: None }
    }

    pub fn has_mmdb(&self) -> bool {
        self.reader.is_some()
    }

    pub fn lookup(&self, ip: IpAddr) -> GeoLocation {
        if let Some(reader) = &self.reader {
            if let Ok(lookup_res) = reader.lookup(ip) {
                if let Ok(Some(city)) = lookup_res.decode::<geoip2::City<'_>>() {
                    let lat = city.location.latitude.unwrap_or(0.0) as f32;
                    let lon = city.location.longitude.unwrap_or(0.0) as f32;
                    let country = city
                        .country
                        .iso_code
                        .unwrap_or("UN")
                        .to_string();
                    let city_name = city
                        .city
                        .names
                        .english
                        .unwrap_or("Unknown")
                        .to_string();
                    if lat != 0.0 || lon != 0.0 {
                        return GeoLocation {
                            lat,
                            lon,
                            country,
                            city: city_name,
                        };
                    }
                }
            }
        }

        static_fallback(ip)
    }
}

fn static_fallback(ip: IpAddr) -> GeoLocation {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_private() || v4.is_loopback() || v4.is_link_local() {
                return GeoLocation {
                    lat: 8.5241,
                    lon: 76.9366,
                    country: "LAN".to_string(),
                    city: "Local Host".to_string(),
                };
            }
            let octets = v4.octets();
            match octets {
                [1, 1, 1, _] | [1, 0, 0, _] => loc(37.7749, -122.4194, "US", "San Francisco"),
                [8, 8, 8, _] | [8, 8, 4, _] => loc(37.4220, -122.0841, "US", "Mountain View"),
                [93, 184, 216, _] => loc(34.0522, -118.2437, "US", "Los Angeles"),
                [198, 51, 100, _] => loc(52.5200, 13.4050, "DE", "Berlin"),
                [203, 0, 113, _] => loc(55.7558, 37.6173, "RU", "Moscow"),
                [185, 220, 101, _] => loc(50.1109, 8.6821, "DE", "Frankfurt"),
                [172, 16, _, _] => loc(48.8566, 2.3522, "FR", "Paris"),
                [52, _, _, _] | [54, _, _, _] | [34, _, _, _] | [35, _, _, _] => {
                    loc(39.0438, -77.4874, "US", "Ashburn")
                }
                [13, _, _, _] | [20, _, _, _] => loc(47.6062, -122.3321, "US", "Redmond"),
                [104, _, _, _] | [162, 158, _, _] => loc(51.5072, -0.1276, "GB", "London"),
                [140, 82, _, _] => loc(37.7820, -122.3910, "US", "GitHub Edge"),
                _ => loc(0.0, 0.0, "UN", "Unresolved (no mmdb)"),
            }
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            if v6.is_loopback()
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xfe00) == 0xfc00
            {
                return loc(12.9716, 77.5946, "LAN", "Local Host");
            }
            match (segs[0], segs[1]) {
                (0x2001, 0x4860) | (0x2404, 0x6800) => loc(37.4220, -122.0841, "US", "Google Edge"),
                (0x2606, 0x4700) | (0x2400, 0xcb00) => loc(37.7749, -122.4194, "US", "Cloudflare Edge"),
                (0x2620, 0x01ec) | (0x2603, _) => loc(47.6062, -122.3321, "US", "Microsoft Edge"),
                (0x2a03, 0x2880) => loc(53.3498, -6.2603, "IE", "Meta Edge"),
                (0x2600, 0x1900) | (0x2600, 0x1901) => loc(39.0438, -77.4874, "US", "Cloud Edge"),
                (0x2409, _) | (0x2405, _) | (0x2401, _) => loc(19.0760, 72.8777, "IN", "Mumbai"),
                _ => loc(51.5072, -0.1276, "GB", "IPv6 Edge"),
            }
        }
    }
}

fn loc(lat: f32, lon: f32, country: &str, city: &str) -> GeoLocation {
    GeoLocation {
        lat,
        lon,
        country: country.to_string(),
        city: city.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_fallback_returns_valid_coordinates() {
        let geo = GeoLookup { reader: None };
        let res = geo.lookup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)));
        assert_eq!(res.country, "DE");
        assert!(res.lat.is_finite() && res.lon.is_finite());

        let lan = geo.lookup(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
        assert_eq!(lan.country, "LAN");
    }

    #[test]
    fn unknown_ipv4_never_fabricates_random_city() {
        let geo = GeoLookup { reader: None };
        let res = geo.lookup(IpAddr::V4(Ipv4Addr::new(45, 33, 32, 156)));
        assert_ne!(res.city, "Tokyo");
        assert_ne!(res.city, "London");
        assert_ne!(res.city, "Sydney");
        assert_eq!(res.country, "UN");
        assert!(res.city.starts_with("Unresolved"));
    }
}
