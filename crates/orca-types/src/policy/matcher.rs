/// Pure-Rust zero-panic glob matcher supporting `*`, `**`, and `?` over normalized slash paths.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let norm_pat = pattern.replace('\\', "/");
    let norm_txt = text.replace('\\', "/");
    if norm_pat == "**" || norm_pat == "*" {
        return true;
    }
    let pat_chars: Vec<char> = norm_pat.chars().collect();
    let txt_chars: Vec<char> = norm_txt.chars().collect();
    glob_match_iter(&pat_chars, &txt_chars, 0, 0)
}

fn glob_match_iter(pat: &[char], txt: &[char], mut pi: usize, mut ti: usize) -> bool {
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    let mut star_is_double = false;

    while ti < txt.len() {
        if pi + 1 < pat.len() && pat[pi] == '*' && pat[pi + 1] == '*' {
            pi += 2;
            if pi < pat.len() && pat[pi] == '/' && glob_match_iter(pat, txt, pi + 1, ti) {
                return true;
            }
            star_pi = Some(pi);
            star_ti = ti;
            star_is_double = true;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_pi = Some(pi + 1);
            star_ti = ti;
            star_is_double = false;
            pi += 1;
        } else if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            if !star_is_double && txt[star_ti] == '/' {
                return false;
            }
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < pat.len() {
        if pat[pi] == '*'
            || (pat[pi] == '/' && pi >= 2 && pat[pi - 1] == '*' && pat[pi - 2] == '*')
        {
            pi += 1;
        } else {
            break;
        }
    }
    pi == pat.len()
}
