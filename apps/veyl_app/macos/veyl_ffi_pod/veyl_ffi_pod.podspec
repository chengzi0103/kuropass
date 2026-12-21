Pod::Spec.new do |s|
  s.name             = 'veyl_ffi_pod'
  s.version          = '0.1.0'
  s.summary          = 'Veyl Rust cryptographic & storage engine for macOS'
  s.homepage         = 'https://veyl.sh'
  s.license          = { :type => 'MIT' }
  s.author           = { 'Veyl' => 'dev@veyl.sh' }
  s.source           = { :path => '.' }
  s.platform         = :osx, '10.15'
  s.preserve_paths   = 'libveyl_ffi.dylib'
  s.script_phase = {
    :name => 'Embed Veyl Rust FFI Dylib',
    :script => 'mkdir -p "${BUILT_PRODUCTS_DIR}/${FRAMEWORKS_FOLDER_PATH}" && cp -f "${PODS_TARGET_SRCROOT}/libveyl_ffi.dylib" "${BUILT_PRODUCTS_DIR}/${FRAMEWORKS_FOLDER_PATH}/libveyl_ffi.dylib" && codesign --force --sign "${EXPANDED_CODE_SIGN_IDENTITY:--}" "${BUILT_PRODUCTS_DIR}/${FRAMEWORKS_FOLDER_PATH}/libveyl_ffi.dylib"',
    :execution_position => :after_compile
  }
end
