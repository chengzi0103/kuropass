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
end
