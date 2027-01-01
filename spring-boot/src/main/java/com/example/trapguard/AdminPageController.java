package com.example.trapguard;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/** /admin 과 /admin/ 을 관리 화면 첫 파일로 보낸다. 화면 파일은 static/admin 에 있다(빌드 때 shared/admin-ui에서 복사). */
@Controller
public class AdminPageController {

    @GetMapping("/admin")
    public String root() {
        return "redirect:/admin/";
    }

    @GetMapping("/admin/")
    public String index() {
        return "forward:/admin/index.html";
    }
}
