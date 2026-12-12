#include <registry/Platform.hpp>
#include <registry/Registry.hpp>
#include "PlatformUtil.hpp"

namespace registry
{
  void Platform::register_routes(rix::App &app)
  {
    register_auth_routes(app);
    register_publisher_routes(app);
    register_token_routes(app);
    register_authorization_routes(app);
    register_admin_routes(app);
  }

}
