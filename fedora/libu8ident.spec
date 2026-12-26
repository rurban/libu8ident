Name:           libu8ident
Version:        0.8
Release:        1%{?dist}
Summary:        Check Unicode security guidelines for identifiers

# Apache-2.0: the library
# Unicode-3.0: the generated tables from the Unicode Character Database
# GPL-1.0-or-later OR Artistic-1.0-Perl: normalization tables from
#   perl Unicode::Normalize (un8if*.h)
License:        Apache-2.0 AND Unicode-3.0 AND (GPL-1.0-or-later OR Artistic-1.0-Perl)
URL:            https://github.com/rurban/libu8ident
Source0:        %{url}/releases/download/%{version}/%{name}-%{version}.tar.xz

BuildRequires:  gcc
BuildRequires:  make

%description
Check identifiers for the Unicode security guidelines TR31 and TR39,
with all the TR39 mixed-script profiles, the TR31 identifier character
sets, and the Unicode normalizations. For parsers of programming
languages, file systems, user names and the like.

libu8ident is the configurable library with all profiles.
libu8ident_c is a small, fast, TR39-specialized variant for C and C++
compilers (profile 4, NFC, TR39 identifier characters).

%package        devel
Summary:        Development files for %{name}
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description    devel
The %{name}-devel package contains the headers, the pkg-config files and
the manual pages for developing applications that use %{name} or
libu8ident_c.

%package -n     u8idlint
Summary:        Check source files for Unicode identifier security issues

%description -n u8idlint
u8idlint checks the identifiers in source files and texts for the Unicode
security guidelines TR31 and TR39: mixed scripts, confusables, bidi and
normalization attacks.

%prep
%autosetup

%build
%configure --disable-static
%make_build

%install
%make_install
find %{buildroot} -name '*.la' -delete
# the docs are packaged with %%doc and %%license
rm -rf %{buildroot}%{_datadir}/%{name}

%check
%make_build check

%files
%license LICENSE NOTICE
%doc README.md NEWS
%{_libdir}/libu8ident.so.2{,.*}
%{_libdir}/libu8ident_c.so.2{,.*}

%files devel
%doc doc/*.md
%{_includedir}/u8ident.h
%{_includedir}/u8ident_c.h
%{_libdir}/libu8ident.so
%{_libdir}/libu8ident_c.so
%{_libdir}/pkgconfig/libu8ident.pc
%{_libdir}/pkgconfig/libu8ident_c.pc
%{_mandir}/man3/u8ident.3*
%{_mandir}/man3/u8ident_c.3*

%files -n u8idlint
%license LICENSE NOTICE
%{_bindir}/u8idlint
%{_mandir}/man1/u8idlint.1*

%changelog
* Sun Dec 27 2026 Reini Urban <reini.urban@gmail.com> - 0.8-1
- Update to 0.8
- u8ident_c.h is installed upstream

* Sat Dec 26 2026 Reini Urban <reini.urban@gmail.com> - 0.7-1
- Initial package
