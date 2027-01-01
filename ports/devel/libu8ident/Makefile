PORTNAME=	libu8ident
DISTVERSION=	0.8
CATEGORIES=	devel
MASTER_SITES=	https://github.com/rurban/libu8ident/releases/download/${DISTVERSION}/

MAINTAINER=	reini.urban@gmail.com
COMMENT=	Check Unicode security guidelines for identifiers
WWW=		https://github.com/rurban/libu8ident

LICENSE=	APACHE20 GPLv2+
LICENSE_COMB=	dual
LICENSE_FILE_APACHE20=	${WRKSRC}/LICENSE
LICENSE_FILE_GPLv2+ =	${WRKSRC}/COPYING

LIB_DEPENDS=	libunistring.so:devel/libunistring

USES=		gmake libtool localbase pathfix pkgconfig tar:xz
USE_LDCONFIG=	yes

GNU_CONFIGURE=	yes
CONFIGURE_ARGS=	--disable-static

INSTALL_TARGET=	install-strip
TEST_TARGET=	check

post-install:
	${RM} -r ${STAGEDIR}${DATADIR}

.include <bsd.port.mk>
