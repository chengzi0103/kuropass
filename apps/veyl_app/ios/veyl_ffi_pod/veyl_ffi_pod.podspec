Pod::Spec.new do |s|
  s.name             = 'veyl_ffi_pod'
  s.version          = '0.1.0'
  s.summary          = 'Veyl Rust cryptographic & storage engine for iOS/iPadOS'
  s.homepage         = 'https://veyl.sh'
  s.license          = { :type => 'MIT' }
  s.author           = { 'Veyl' => 'dev@veyl.sh' }
  s.source           = { :path => '.' }
  s.platform         = :ios, '15.5'
  s.vendored_frameworks = 'VeylFfi.xcframework'
  s.libraries        = 'resolv', 'c++'
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'OTHER_LDFLAGS' => '-Wl,-u,_veyl_open -Wl,-u,_veyl_call -Wl,-u,_veyl_free_string -Wl,-u,_veyl_close'
  }
  s.user_target_xcconfig = {
    'OTHER_LDFLAGS' => '-Wl,-u,_veyl_open -Wl,-u,_veyl_call -Wl,-u,_veyl_free_string -Wl,-u,_veyl_close'
  }
end
